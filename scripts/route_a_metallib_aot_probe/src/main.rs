//! Route A AOT probe: compile the pipeline functions of each metallib for one Khronos device
//! profile (the Turnip A650 profile, exported under Mesa's drm-shim) through metal2vulkan, as an
//! image build would ahead of time, and print one JSON line per function: stage, outcome class,
//! the error's first line and the milliseconds spent.
//!
//! - A kernel compiles as a compute pipeline; one that needs tile attachments compiles as a tile
//!   pipeline over one attachment (BGRA8Unorm, then RGBA16Float).
//! - A vertex function compiles as a render pipeline, with a vertex descriptor feeding each of its
//!   stage-input attributes its own type from buffer 30.
//! - A fragment function compiles paired with each vertex function of its library in turn until one
//!   links; a color attachment whose output does not fit steps through `FORMATS`.
//! - Visible, extern and exported functions are not pipelines; they are listed as `skipped`.
//!
//! Function constants are left at their defaults; each compile has a 20 s budget.
//!
//! Usage: route-a-metallib-aot-probe PROFILE.json LIB.metallib... > outcomes.jsonl
use metal2vulkan::Budget;
use metal2vulkan::device::{Device, DeviceDescription};
use metal2vulkan::error::{DescriptorError, Error, RuntimeInput};
use metal2vulkan::library::{FunctionStage, Library};
use metal2vulkan::library::Function;
use metal2vulkan::metal::{PixelFormat, VertexFormat};
use metal2vulkan::pipeline::{VertexAttributeDescriptor, VertexBufferLayoutDescriptor, VertexDescriptor};
use metal2vulkan::pipeline::{
    ColorAttachmentDescriptor, ComputePipelineDescriptor, FunctionDescriptor,
    RenderPipelineDescriptor, StageEntries, StageSource, TileRenderPipelineDescriptor,
};

/// The formats tried in turn for a color attachment whose output's class or width does not fit.
const FORMATS: [PixelFormat; 9] = [
    PixelFormat::BGRA8Unorm, PixelFormat::RGBA16Float, PixelFormat::RG16Float, PixelFormat::R16Float,
    PixelFormat::R8Unorm, PixelFormat::RG8Unorm, PixelFormat::R32Uint, PixelFormat::RGBA32Uint,
    PixelFormat::R32Sint,
];
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn class(e: &Error) -> &'static str {
    match e {
        Error::Unsupported(_) => "unsupported",
        Error::NeedsInput(_) => "needs_input",
        Error::InvalidInput(_) => "invalid_input",
        Error::InvalidDescriptor(_) => "invalid_descriptor",
        Error::LimitExceeded(_) => "limit",
        Error::Budget(_) => "budget",
        Error::Internal(_) => "internal",
        _ => "other",
    }
}

/// A vertex descriptor feeding each `[[attribute(n)]]` the vertex format of its own type, all from
/// buffer 30 (clear of the functions' own `[[buffer(n)]]` arguments) at 16-byte offsets; `None`
/// for a vertex function without stage-input attributes.
fn vertex_descriptor(f: &Function, budget: &Budget) -> Result<Option<VertexDescriptor>, Error> {
    let props = f.properties(budget)?;
    let Some(attrs) = props.vertex_attributes() else { return Ok(None) };
    let mut d = VertexDescriptor::new();
    let mut offset = 0;
    for a in attrs {
        use VertexFormat as V;
        let format = match format!("{:?}", a.attribute_type()).as_str() {
            "Float" => V::Float, "Float2" => V::Float2, "Float3" => V::Float3, "Float4" => V::Float4,
            "Half" => V::Half, "Half2" => V::Half2, "Half3" => V::Half3, "Half4" => V::Half4,
            "Int" => V::Int, "Int2" => V::Int2, "Int3" => V::Int3, "Int4" => V::Int4,
            "UInt" => V::UInt, "UInt2" => V::UInt2, "UInt3" => V::UInt3, "UInt4" => V::UInt4,
            "Short" => V::Short, "Short2" => V::Short2, "Short3" => V::Short3, "Short4" => V::Short4,
            "UShort" => V::UShort, "UShort2" => V::UShort2, "UShort3" => V::UShort3, "UShort4" => V::UShort4,
            "Char" => V::Char, "Char2" => V::Char2, "Char3" => V::Char3, "Char4" => V::Char4,
            "UChar" => V::UChar, "UChar2" => V::UChar2, "UChar3" => V::UChar3, "UChar4" => V::UChar4,
            other => panic!("attribute type {other}"),
        };
        d.attributes.insert(a.attribute_index(), VertexAttributeDescriptor::new(format, offset, 30));
        offset += 16;
    }
    d.layouts.insert(30, VertexBufferLayoutDescriptor::new(Some(offset.max(16))));
    Ok(Some(d))
}

fn esc(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            '"' => "\\\"".chars().collect::<Vec<_>>(),
            '\\' => "\\\\".chars().collect(),
            c if (c as u32) < 0x20 => " ".chars().collect(),
            c => vec![c],
        })
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let profile = std::fs::read_to_string(&args[1]).expect("profile");
    let device = Arc::new(
        Device::from_queries(DeviceDescription::from_khronos_json(&profile, None).expect("profile read"))
            .expect("profile refused"),
    );
    let out = Arc::new(Mutex::new(std::io::stdout()));
    for path in &args[2..] {
        let bytes = std::fs::read(path).expect("read");
        let library = match Library::parse(&bytes) {
            Ok(l) => Arc::new(l),
            Err(e) => {
                println!("{{\"lib\":\"{}\",\"parse_error\":\"{}\"}}", esc(path), esc(&e.to_string()));
                continue;
            }
        };
        let infos: Vec<(u32, String, FunctionStage)> = library
            .functions()
            .enumerate()
            .map(|(i, f)| (i as u32, f.name.to_string(), f.stage))
            .collect();
        let vertices: Arc<Vec<u32>> = Arc::new(
            infos.iter().filter(|i| i.2 == FunctionStage::Vertex).map(|i| i.0).collect(),
        );
        let infos = Arc::new(infos);
        let next = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..3)
            .map(|_| {
                let (device, library, infos, next, out, path, vertices) = (
                    device.clone(), library.clone(), infos.clone(), next.clone(), out.clone(),
                    path.clone(), vertices.clone(),
                );
                std::thread::spawn(move || loop {
                    let k = next.fetch_add(1, Ordering::Relaxed);
                    let Some((index, name, stage)) = infos.get(k).cloned() else { break };
                    let start = Instant::now();
                    let budget = || Budget::with_deadline(Instant::now().checked_add(Duration::from_secs(20)));
                    let result: Result<String, Error> = (|| {
                        let f = library.function_at(index)?;
                        match stage {
                            FunctionStage::Kernel => {
                                let d = ComputePipelineDescriptor::new(StageSource::Function(FunctionDescriptor::new(f.clone())));
                                match device.compile_compute_pipeline(&d, &budget()) {
                                    Ok(_) => Ok(String::new()),
                                    // A tile function: compile it as a tile pipeline over one
                                    // attachment, as CoreAnimation's tile passes draw.
                                    Err(Error::NeedsInput(RuntimeInput::TileAttachments)) => {
                                        let mut last = None;
                                        for fmt in [PixelFormat::BGRA8Unorm, PixelFormat::RGBA16Float] {
                                            let mut t = TileRenderPipelineDescriptor::new(StageSource::Function(FunctionDescriptor::new(f.clone())));
                                            t.color_attachment_formats[0] = Some(fmt);
                                            t.threadgroup_size_matches_tile_size = true;
                                            match device.compile_tile_pipeline(&t, &budget()) {
                                                Ok(_) => return Ok(format!("tile pipeline, attachment 0 {fmt:?}")),
                                                Err(e) => last = Some(e),
                                            }
                                        }
                                        Err(last.unwrap())
                                    }
                                    Err(e) => Err(e),
                                }
                            }
                            FunctionStage::Vertex => {
                                let vd = vertex_descriptor(&f, &budget())?;
                                let mut d = RenderPipelineDescriptor::new(StageSource::Function(FunctionDescriptor::new(f)));
                                d.vertex_descriptor = vd;
                                d.rasterization_enabled = d.vertex_returns_value(&budget(), &StageEntries::new())?;
                                device.compile_render_pipeline(&d, &budget()).map(|_| String::new())
                            }
                            FunctionStage::Fragment => {
                                let mut last = None;
                                for &v in vertices.iter() {
                                    let vf = library.function_at(v)?;
                                    let vd = vertex_descriptor(&vf, &budget())?;
                                    let mut d = RenderPipelineDescriptor::new(StageSource::Function(FunctionDescriptor::new(vf)));
                                    d.vertex_descriptor = vd;
                                    d.fragment = Some(StageSource::Function(FunctionDescriptor::new(library.function_at(index)?)));
                                    for c in d.color_attachments.iter_mut() {
                                        *c = Some(ColorAttachmentDescriptor::new(PixelFormat::BGRA8Unorm));
                                    }
                                    let mut tries = 0;
                                    loop {
                                        match device.compile_render_pipeline(&d, &budget()) {
                                            Ok(_) => return Ok(format!("with vertex #{v}")),
                                            Err(Error::InvalidDescriptor(DescriptorError::ColorAttachment { index, .. }))
                                                if tries < 8 * FORMATS.len() =>
                                            {
                                                tries += 1;
                                                let c = d.color_attachments[index as usize].as_mut().unwrap();
                                                let k = FORMATS.iter().position(|f| *f == c.pixel_format).unwrap_or(0);
                                                if k + 1 == FORMATS.len() {
                                                    last = Some(Error::InvalidDescriptor(DescriptorError::ColorAttachment { index, metal: metal2vulkan::error::MetalAnswer::NilWithError }));
                                                    break;
                                                }
                                                c.pixel_format = FORMATS[k + 1];
                                            }
                                            Err(e) => { last = Some(e); break; }
                                        }
                                    }
                                }
                                match last { Some(e) => Err(e), None => Ok("not compiled: no vertex in library".to_string()) }
                            }
                            _ => Ok("not compiled: stage".to_string()),
                        }
                    })();
                    let ms = start.elapsed().as_millis();
                    let line = match result {
                        Ok(note) => format!(
                            "{{\"lib\":\"{}\",\"fn\":\"{}\",\"stage\":\"{:?}\",\"class\":\"{}\",\"note\":\"{}\",\"ms\":{ms}}}",
                            esc(&path), esc(&name), stage,
                            if note.starts_with("not compiled") { "skipped" } else { "ok" }, esc(&note)),
                        Err(e) => format!(
                            "{{\"lib\":\"{}\",\"fn\":\"{}\",\"stage\":\"{:?}\",\"class\":\"{}\",\"error\":\"{}\",\"ms\":{ms}}}",
                            esc(&path), esc(&name), stage, class(&e),
                            esc(e.to_string().lines().next().unwrap_or(""))),
                    };
                    use std::io::Write;
                    let mut o = out.lock().unwrap();
                    let _ = writeln!(o, "{line}");
                })
            })
            .collect();
        for t in threads {
            let _ = t.join();
        }
    }
}

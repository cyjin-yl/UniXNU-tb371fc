//! Route A AOT probe: compile the pipeline functions of each metallib for one Khronos device
//! profile (the Turnip A650 profile, exported under Mesa's drm-shim) through metal2vulkan, as an
//! image build would ahead of time, and print one JSON line per function: stage, outcome class,
//! the error's first line and the milliseconds spent. Failures also name their `failure_source`
//! (`translator`, `runtime` or `probe`) separately from the typed class.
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
//! With `--vulkan CACHE_DIR` in place of a profile, the device is the first Vulkan device the
//! loader lists, opened through metal2vulkan-runtime with its pipeline cache in `CACHE_DIR`: each
//! pipeline the runtime accepts is then made as Metal's driver would make it, a pipeline state
//! and its main pipelines (`finish_pipeline`), through the Vulkan driver's own compiler, and the
//! line adds `vk_ms`. A run on a warm `CACHE_DIR` measures the cached start. The last line is the
//! runtime's totals, including both lowerings made and lowerings loaded from disk. Functions run
//! one at a time on the runtime, and each line adds `translations`, the lowerings that function's
//! descriptors made; `refused_attempts` counts descriptors refused before the one reported. A
//! refusal stores no lowering, so it is lowered again in every run.
//!
//! Usage: route-a-metallib-aot-probe (PROFILE.json | --vulkan CACHE_DIR) LIB.metallib... > outcomes.jsonl
use metal2vulkan::Budget;
use metal2vulkan::device::{Device, DeviceDescription};
use metal2vulkan::error::{DescriptorError, Error, RuntimeInput};
use metal2vulkan::library::Function;
use metal2vulkan::library::{FunctionStage, Library};
use metal2vulkan::metal::{DataType, PixelFormat, VertexFormat};
use metal2vulkan::pipeline::{
    ColorAttachmentDescriptor, ComputePipelineDescriptor, FunctionDescriptor,
    RenderPipelineDescriptor, StageEntries, StageSource, TileRenderPipelineDescriptor,
};
use metal2vulkan::pipeline::{
    VertexAttributeDescriptor, VertexBufferLayoutDescriptor, VertexDescriptor,
};
use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// The formats tried in turn for a color attachment whose output's class or width does not fit.
const FORMATS: [PixelFormat; 9] = [
    PixelFormat::BGRA8Unorm,
    PixelFormat::RGBA16Float,
    PixelFormat::RG16Float,
    PixelFormat::R16Float,
    PixelFormat::R8Unorm,
    PixelFormat::RG8Unorm,
    PixelFormat::R32Uint,
    PixelFormat::RGBA32Uint,
    PixelFormat::R32Sint,
];
const TILE_RUNTIME_SKIP: &str = "not compiled: runtime has no tile pipeline state API";

/// A function's failure: the translator's refusal, the runtime's (Vulkan) after it accepted, or a
/// vertex attribute for which this probe cannot construct a Metal vertex descriptor.
#[derive(Debug)]
enum Fail {
    Translator(Error),
    Runtime(metal2vulkan_runtime::Error),
    UnsupportedAttribute { attribute: u32, data_type: String },
}

impl From<Error> for Fail {
    fn from(e: Error) -> Fail {
        Fail::Translator(e)
    }
}

impl Fail {
    /// The stage that produced the failure, independent of its typed class.
    fn source(&self) -> &'static str {
        match self {
            Fail::Translator(_) => "translator",
            Fail::Runtime(_) => "runtime",
            Fail::UnsupportedAttribute { .. } => "probe",
        }
    }

    fn class(&self) -> &'static str {
        match self {
            Fail::Translator(e) => class(e),
            Fail::Runtime(e) => runtime_class(e),
            Fail::UnsupportedAttribute { .. } => "unsupported",
        }
    }

    fn first_line(&self) -> String {
        match self {
            Fail::Translator(e) => e.to_string().lines().next().unwrap_or("").to_string(),
            Fail::Runtime(e) => e.to_string().lines().next().unwrap_or("").to_string(),
            Fail::UnsupportedAttribute {
                attribute,
                data_type,
            } => {
                format!("vertex attribute {attribute} has unsupported data type {data_type}")
            }
        }
    }
}

/// A runtime-created pipeline state whose main pipelines can be finished synchronously.
trait PipelineState {
    fn finish_pipeline(&self) -> Result<(), metal2vulkan_runtime::Error>;
}

impl PipelineState for metal2vulkan_runtime::ComputePipelineState {
    fn finish_pipeline(&self) -> Result<(), metal2vulkan_runtime::Error> {
        self.finish_pipeline()
    }
}

impl PipelineState for metal2vulkan_runtime::RenderPipelineState {
    fn finish_pipeline(&self) -> Result<(), metal2vulkan_runtime::Error> {
        self.finish_pipeline()
    }
}

/// The runtime operations the probe uses. Keeping this boundary small lets the ownership of
/// lowering be tested without a Vulkan device: the runtime, never the probe's translator, performs
/// the lowering for a pipeline state.
trait RuntimePipelines: Send + Sync {
    type ComputeState: PipelineState;
    type RenderState: PipelineState;

    fn translator(&self) -> &Device;
    fn new_compute_pipeline_state<F>(
        &self,
        descriptor: &ComputePipelineDescriptor,
        sampler_ids: F,
    ) -> Result<Self::ComputeState, metal2vulkan_runtime::Error>
    where
        F: FnOnce(
            &[metal2vulkan_runtime::NumberedSampler],
        ) -> Result<Vec<u32>, metal2vulkan_runtime::Error>;
    fn new_render_pipeline_state<F>(
        &self,
        descriptor: &RenderPipelineDescriptor,
        sampler_ids: F,
    ) -> Result<Self::RenderState, metal2vulkan_runtime::Error>
    where
        F: FnOnce(
            &[metal2vulkan_runtime::NumberedSampler],
        ) -> Result<Vec<u32>, metal2vulkan_runtime::Error>;
    fn quiesce(&self, timeout: Duration) -> bool;
    fn metrics(&self) -> metal2vulkan_runtime::Metrics;
}

struct VulkanRuntime(metal2vulkan_runtime::Device);

impl RuntimePipelines for VulkanRuntime {
    type ComputeState = metal2vulkan_runtime::ComputePipelineState;
    type RenderState = metal2vulkan_runtime::RenderPipelineState;

    fn translator(&self) -> &Device {
        self.0.translator()
    }

    fn new_compute_pipeline_state<F>(
        &self,
        descriptor: &ComputePipelineDescriptor,
        sampler_ids: F,
    ) -> Result<Self::ComputeState, metal2vulkan_runtime::Error>
    where
        F: FnOnce(
            &[metal2vulkan_runtime::NumberedSampler],
        ) -> Result<Vec<u32>, metal2vulkan_runtime::Error>,
    {
        self.0.new_compute_pipeline_state(descriptor, sampler_ids)
    }

    fn new_render_pipeline_state<F>(
        &self,
        descriptor: &RenderPipelineDescriptor,
        sampler_ids: F,
    ) -> Result<Self::RenderState, metal2vulkan_runtime::Error>
    where
        F: FnOnce(
            &[metal2vulkan_runtime::NumberedSampler],
        ) -> Result<Vec<u32>, metal2vulkan_runtime::Error>,
    {
        self.0.new_render_pipeline_state(descriptor, sampler_ids)
    }

    fn quiesce(&self, timeout: Duration) -> bool {
        self.0.quiesce(timeout)
    }

    fn metrics(&self) -> metal2vulkan_runtime::Metrics {
        self.0.counters().metrics()
    }
}

/// The translator alone, on a profile, or the runtime on a live Vulkan device.
enum Backend<R: RuntimePipelines = VulkanRuntime> {
    Profile(Device),
    /// The runtime, and the next sampler index of its grant (1 to 3,999) for constexpr samplers.
    Runtime {
        runtime: R,
        next: AtomicU32,
    },
}

impl<R: RuntimePipelines> Backend<R> {
    fn translator(&self) -> &Device {
        match self {
            Backend::Profile(d) => d,
            Backend::Runtime { runtime, .. } => runtime.translator(),
        }
    }

    fn is_runtime(&self) -> bool {
        matches!(self, Backend::Runtime { .. })
    }

    /// Lowerings the runtime has made so far (not those it loaded from its store).
    fn translations(&self) -> u64 {
        match self {
            Backend::Profile(_) => 0,
            Backend::Runtime { runtime, .. } => runtime.metrics().translations,
        }
    }

    /// Compile on a profile, or make the state and its main pipelines on the runtime. The runtime
    /// call owns lowering and its disk cache; the probe must not lower once before calling it.
    fn compile_compute(
        &self,
        d: &ComputePipelineDescriptor,
        budget: &Budget,
    ) -> Result<Option<u128>, Fail> {
        match self {
            Backend::Profile(device) => device
                .compile_compute_pipeline(d, budget)
                .map(|_| None)
                .map_err(Fail::Translator),
            Backend::Runtime { runtime, next } => {
                let start = Instant::now();
                let state = runtime
                    .new_compute_pipeline_state(d, |s| {
                        Ok(s.iter()
                            .map(|_| next.fetch_add(1, Ordering::Relaxed))
                            .collect())
                    })
                    .map_err(Fail::Runtime)?;
                state.finish_pipeline().map_err(Fail::Runtime)?;
                Ok(Some(start.elapsed().as_millis()))
            }
        }
    }

    /// Compile on a profile, or make the state and its main pipelines on the runtime.
    fn compile_render(
        &self,
        d: &RenderPipelineDescriptor,
        budget: &Budget,
    ) -> Result<Option<u128>, Fail> {
        match self {
            Backend::Profile(device) => device
                .compile_render_pipeline(d, budget)
                .map(|_| None)
                .map_err(Fail::Translator),
            Backend::Runtime { runtime, next } => {
                let start = Instant::now();
                let state = runtime
                    .new_render_pipeline_state(d, |s| {
                        Ok(s.iter()
                            .map(|_| next.fetch_add(1, Ordering::Relaxed))
                            .collect())
                    })
                    .map_err(Fail::Runtime)?;
                state.finish_pipeline().map_err(Fail::Runtime)?;
                Ok(Some(start.elapsed().as_millis()))
            }
        }
    }
}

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

fn runtime_class(e: &metal2vulkan_runtime::Error) -> &'static str {
    match e {
        metal2vulkan_runtime::Error::Translation { error, .. } => class(error),
        metal2vulkan_runtime::Error::Unsupported(_) => "unsupported",
        metal2vulkan_runtime::Error::Limit(_) => "limit",
        _ => "runtime",
    }
}

fn needs_tile_attachments(failure: &Fail) -> bool {
    match failure {
        Fail::Translator(Error::NeedsInput(RuntimeInput::TileAttachments)) => true,
        Fail::Runtime(metal2vulkan_runtime::Error::Translation {
            error: Error::NeedsInput(RuntimeInput::TileAttachments),
            ..
        }) => true,
        _ => false,
    }
}

/// The vertex format of a scalar or vector vertex attribute. Metal data types with no equivalent
/// vertex format are refusals, not panics: the function still gets a JSONL outcome.
fn vertex_format(data_type: DataType) -> Result<VertexFormat, Fail> {
    use DataType as D;
    use VertexFormat as V;
    let format = match data_type {
        D::Float => V::Float,
        D::Float2 => V::Float2,
        D::Float3 => V::Float3,
        D::Float4 => V::Float4,
        D::Half => V::Half,
        D::Half2 => V::Half2,
        D::Half3 => V::Half3,
        D::Half4 => V::Half4,
        D::Int => V::Int,
        D::Int2 => V::Int2,
        D::Int3 => V::Int3,
        D::Int4 => V::Int4,
        D::UInt => V::UInt,
        D::UInt2 => V::UInt2,
        D::UInt3 => V::UInt3,
        D::UInt4 => V::UInt4,
        D::Short => V::Short,
        D::Short2 => V::Short2,
        D::Short3 => V::Short3,
        D::Short4 => V::Short4,
        D::UShort => V::UShort,
        D::UShort2 => V::UShort2,
        D::UShort3 => V::UShort3,
        D::UShort4 => V::UShort4,
        D::Char => V::Char,
        D::Char2 => V::Char2,
        D::Char3 => V::Char3,
        D::Char4 => V::Char4,
        D::UChar => V::UChar,
        D::UChar2 => V::UChar2,
        D::UChar3 => V::UChar3,
        D::UChar4 => V::UChar4,
        other => {
            return Err(Fail::UnsupportedAttribute {
                attribute: 0,
                data_type: format!("{other:?}"),
            });
        }
    };
    Ok(format)
}

/// A vertex descriptor feeding each `[[attribute(n)]]` the vertex format of its own type, all from
/// buffer 30 (clear of the functions' own `[[buffer(n)]]` arguments) at 16-byte offsets; `None`
/// for a vertex function without stage-input attributes.
fn vertex_descriptor(f: &Function, budget: &Budget) -> Result<Option<VertexDescriptor>, Fail> {
    let props = f.properties(budget).map_err(Fail::Translator)?;
    let Some(attrs) = props.vertex_attributes() else {
        return Ok(None);
    };
    let mut d = VertexDescriptor::new();
    let mut offset = 0;
    for a in attrs {
        let format = vertex_format(a.attribute_type()).map_err(|failure| match failure {
            Fail::UnsupportedAttribute { data_type, .. } => Fail::UnsupportedAttribute {
                attribute: a.attribute_index(),
                data_type,
            },
            other => other,
        })?;
        d.attributes.insert(
            a.attribute_index(),
            VertexAttributeDescriptor::new(format, offset, 30),
        );
        offset += 16;
    }
    d.layouts
        .insert(30, VertexBufferLayoutDescriptor::new(Some(offset.max(16))));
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

fn write_line(out: &mut impl Write, line: &str) -> io::Result<()> {
    writeln!(out, "{line}")
}

fn stdout_lock(out: &Mutex<io::Stdout>) -> io::Result<MutexGuard<'_, io::Stdout>> {
    out.lock()
        .map_err(|_| io::Error::other("stdout lock poisoned"))
}

fn runtime_totals_line(m: &metal2vulkan_runtime::Metrics, constexpr_samplers: u32) -> String {
    format!(
        "{{\"runtime\":{{\"pipelines_created\":{},\"pipeline_creation_ms\":{},\"translations\":{},\"translations_loaded\":{},\"constexpr_samplers\":{constexpr_samplers}}}}}",
        m.pipelines_created,
        m.pipeline_creation_nanos / 1_000_000,
        m.translations,
        m.translations_loaded,
    )
}

fn outcome_class(note: &str) -> &'static str {
    if note.starts_with("not compiled") {
        "skipped"
    } else {
        "ok"
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        return Err(
            "usage: route-a-metallib-aot-probe (PROFILE.json | --vulkan CACHE_DIR) LIB.metallib..."
                .into(),
        );
    }
    let (device, libs): (Arc<Backend>, &[String]) = if args[1] == "--vulkan" {
        if args.len() < 4 {
            return Err("--vulkan requires CACHE_DIR and at least one LIB.metallib".into());
        }
        let instance = metal2vulkan_runtime::Instance::new(&[]).expect("instance");
        let physical = instance
            .physical_devices()
            .expect("devices")
            .into_iter()
            .next()
            .expect("no device");
        let mut options = metal2vulkan_runtime::DeviceOptions::default();
        options.pipeline_cache_dir = Some(args[2].clone().into());
        let rt = metal2vulkan_runtime::Device::new(&physical, options).expect("runtime device");
        rt.grant_indices(metal2vulkan_runtime::IndexClass::Sampler, 1, 3999)
            .expect("sampler grant");
        // The instance outlives every device of it.
        std::mem::forget(instance);
        (
            Arc::new(Backend::Runtime {
                runtime: VulkanRuntime(rt),
                next: AtomicU32::new(1),
            }),
            &args[3..],
        )
    } else {
        let profile = std::fs::read_to_string(&args[1]).expect("profile");
        let d = Device::from_queries(
            DeviceDescription::from_khronos_json(&profile, None).expect("profile read"),
        )
        .expect("profile refused");
        (Arc::new(Backend::Profile(d)), &args[2..])
    };
    let out = Arc::new(Mutex::new(std::io::stdout()));
    for path in libs {
        let bytes = std::fs::read(path).expect("read");
        let library = match Library::parse(&bytes) {
            Ok(l) => Arc::new(l),
            Err(e) => {
                let line = format!(
                    "{{\"lib\":\"{}\",\"parse_error\":\"{}\"}}",
                    esc(path),
                    esc(&e.to_string())
                );
                write_line(&mut *stdout_lock(&out)?, &line)?;
                continue;
            }
        };
        let infos: Vec<(u32, String, FunctionStage)> = library
            .functions()
            .enumerate()
            .map(|(i, f)| (i as u32, f.name.to_string(), f.stage))
            .collect();
        let vertices: Arc<Vec<u32>> = Arc::new(
            infos
                .iter()
                .filter(|i| i.2 == FunctionStage::Vertex)
                .map(|i| i.0)
                .collect(),
        );
        let infos = Arc::new(infos);
        let next = Arc::new(AtomicUsize::new(0));
        // The runtime's counters are device-wide, so it gets one worker: each line's
        // `translations` is then exactly the lowering that function's descriptors caused.
        let workers = if device.is_runtime() { 1 } else { 3 };
        let threads: Vec<_> = (0..workers)
            .map(|_| {
                let (device, library, infos, next, out, path, vertices) = (
                    device.clone(), library.clone(), infos.clone(), next.clone(), out.clone(),
                    path.clone(), vertices.clone(),
                );
                std::thread::spawn(move || -> Result<(), String> {
                    loop {
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        let Some((index, name, stage)) = infos.get(k).cloned() else { break };
                        let start = Instant::now();
                        let budget = || Budget::with_deadline(Instant::now().checked_add(Duration::from_secs(20)));
                        // Descriptors the search tried and Metal's validation or the translator refused
                        // before the one reported: each is lowered again in every run, since a
                        // refusal leaves no lowering in the runtime's store.
                        let mut refused_attempts = 0u32;
                        let translations_before = device.translations();
                        let result: Result<(String, Option<u128>), Fail> = (|| {
                            let f = library.function_at(index)?;
                            match stage {
                                FunctionStage::Kernel => {
                                    let d = ComputePipelineDescriptor::new(StageSource::Function(FunctionDescriptor::new(f.clone())));
                                    match device.compile_compute(&d, &budget()) {
                                        Ok(vk_ms) => Ok((String::new(), vk_ms)),
                                        Err(failure) if needs_tile_attachments(&failure) => {
                                            if device.is_runtime() {
                                                // metal2vulkan-runtime has compute and render
                                                // state constructors, but no tile state constructor.
                                                // Do not call the translator separately: that would
                                                // lower again outside the runtime's disk cache and
                                                // make a warm run look cheaper than it is.
                                                return Ok((TILE_RUNTIME_SKIP.to_string(), None));
                                            }
                                            let mut last = None;
                                            for fmt in [PixelFormat::BGRA8Unorm, PixelFormat::RGBA16Float] {
                                                let mut t = TileRenderPipelineDescriptor::new(StageSource::Function(FunctionDescriptor::new(f.clone())));
                                                t.color_attachment_formats[0] = Some(fmt);
                                                t.threadgroup_size_matches_tile_size = true;
                                                match device.translator().compile_tile_pipeline(&t, &budget()) {
                                                    Ok(_) => return Ok((format!("tile pipeline, attachment 0 {fmt:?}"), None)),
                                                    Err(e) => last = Some(e),
                                                }
                                            }
                                            Err(last.unwrap().into())
                                        }
                                        Err(e) => Err(e),
                                    }
                                }
                                FunctionStage::Vertex => {
                                    let vd = vertex_descriptor(&f, &budget())?;
                                    let mut d = RenderPipelineDescriptor::new(StageSource::Function(FunctionDescriptor::new(f)));
                                    d.vertex_descriptor = vd;
                                    d.rasterization_enabled = d.vertex_returns_value(&budget(), &StageEntries::new())?;
                                    Ok((String::new(), device.compile_render(&d, &budget())?))
                                }
                                FunctionStage::Fragment => {
                                    let mut last: Option<Fail> = None;
                                    for &v in vertices.iter() {
                                        if last.is_some() {
                                            refused_attempts += 1;
                                        }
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
                                            match device.compile_render(&d, &budget()) {
                                                Ok(vk_ms) => return Ok((format!("with vertex #{v}"), vk_ms)),
                                                Err(Fail::Translator(Error::InvalidDescriptor(DescriptorError::ColorAttachment { index, .. })))
                                                    if tries < 8 * FORMATS.len() =>
                                                {
                                                    tries += 1;
                                                    refused_attempts += 1;
                                                    let c = d.color_attachments[index as usize].as_mut().unwrap();
                                                    let k = FORMATS.iter().position(|f| *f == c.pixel_format).unwrap_or(0);
                                                    if k + 1 == FORMATS.len() {
                                                        last = Some(Fail::Translator(Error::InvalidDescriptor(DescriptorError::ColorAttachment { index, metal: metal2vulkan::error::MetalAnswer::NilWithError })));
                                                        break;
                                                    }
                                                    c.pixel_format = FORMATS[k + 1];
                                                }
                                                Err(Fail::Runtime(metal2vulkan_runtime::Error::Translation {
                                                    error: Error::InvalidDescriptor(DescriptorError::ColorAttachment { index, .. }),
                                                    ..
                                                })) if tries < 8 * FORMATS.len() => {
                                                    tries += 1;
                                                    refused_attempts += 1;
                                                    let c = d.color_attachments[index as usize].as_mut().unwrap();
                                                    let k = FORMATS.iter().position(|f| *f == c.pixel_format).unwrap_or(0);
                                                    if k + 1 == FORMATS.len() {
                                                        last = Some(Fail::Translator(Error::InvalidDescriptor(DescriptorError::ColorAttachment { index, metal: metal2vulkan::error::MetalAnswer::NilWithError })));
                                                        break;
                                                    }
                                                    c.pixel_format = FORMATS[k + 1];
                                                }
                                                Err(e) => { last = Some(e); break; }
                                            }
                                        }
                                    }
                                    match last {
                                        Some(e) => Err(e),
                                        None => Ok(("not compiled: no vertex in library".to_string(), None)),
                                    }
                                }
                                _ => Ok(("not compiled: stage".to_string(), None)),
                            }
                        })();
                        let ms = start.elapsed().as_millis();
                        let mut attempts = String::new();
                        if refused_attempts > 0 {
                            attempts += &format!(",\"refused_attempts\":{refused_attempts}");
                        }
                        if device.is_runtime() {
                            let lowered = device.translations() - translations_before;
                            attempts += &format!(",\"translations\":{lowered}");
                        }
                        let line = match result {
                            Ok((note, vk_ms)) => format!(
                                "{{\"lib\":\"{}\",\"fn\":\"{}\",\"stage\":\"{:?}\",\"class\":\"{}\",\"note\":\"{}\",\"ms\":{ms}{}{attempts}}}",
                                esc(&path), esc(&name), stage, outcome_class(&note), esc(&note),
                                vk_ms.map(|v| format!(",\"vk_ms\":{v}")).unwrap_or_default()),
                            Err(failure) => format!(
                                "{{\"lib\":\"{}\",\"fn\":\"{}\",\"stage\":\"{:?}\",\"class\":\"{}\",\"failure_source\":\"{}\",\"error\":\"{}\",\"ms\":{ms}{attempts}}}",
                                esc(&path), esc(&name), stage, failure.class(), failure.source(), esc(&failure.first_line())),
                        };
                        write_line(&mut *stdout_lock(&out).map_err(|e| e.to_string())?, &line)
                            .map_err(|e| e.to_string())?;
                    }
                    Ok(())
                })
            })
            .collect();
        let mut worker_failure = None;
        for thread in threads {
            match thread.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    if worker_failure.is_none() {
                        worker_failure = Some(error);
                    }
                }
                Err(_) => {
                    if worker_failure.is_none() {
                        worker_failure = Some("probe worker panicked".to_string());
                    }
                }
            }
        }
        if let Some(error) = worker_failure {
            return Err(error.into());
        }
    }
    if let Backend::Runtime { runtime, next } = &*device {
        if !runtime.quiesce(Duration::from_secs(30)) {
            return Err("runtime quiesce timed out".into());
        }
        let line = runtime_totals_line(&runtime.metrics(), next.load(Ordering::Relaxed) - 1);
        write_line(&mut *stdout_lock(&out)?, &line)?;
    }
    stdout_lock(&out)?.flush()?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[derive(Default)]
    struct MockCounts {
        compute_created: AtomicUsize,
        render_created: AtomicUsize,
        compute_finished: AtomicUsize,
        render_finished: AtomicUsize,
        compute_seen: AtomicBool,
        render_seen: AtomicBool,
        metrics: Mutex<metal2vulkan_runtime::Metrics>,
    }

    struct MockState {
        counts: Arc<MockCounts>,
        render: bool,
    }

    impl PipelineState for MockState {
        fn finish_pipeline(&self) -> Result<(), metal2vulkan_runtime::Error> {
            if self.render {
                self.counts.render_finished.fetch_add(1, Ordering::Relaxed);
            } else {
                self.counts.compute_finished.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct MockRuntime {
        counts: Arc<MockCounts>,
    }

    impl MockRuntime {
        fn record_pipeline(&self, render: bool) {
            let (created, seen) = if render {
                (&self.counts.render_created, &self.counts.render_seen)
            } else {
                (&self.counts.compute_created, &self.counts.compute_seen)
            };
            created.fetch_add(1, Ordering::Relaxed);
            let mut metrics = self.counts.metrics.lock().unwrap();
            metrics.pipelines_created += 1;
            if seen.swap(true, Ordering::Relaxed) {
                metrics.translations_loaded += 1;
            } else {
                metrics.translations += 1;
            }
        }
    }

    impl RuntimePipelines for MockRuntime {
        type ComputeState = MockState;
        type RenderState = MockState;

        fn translator(&self) -> &Device {
            panic!("the runtime probe must not lower through the translator directly")
        }

        fn new_compute_pipeline_state<F>(
            &self,
            _descriptor: &ComputePipelineDescriptor,
            sampler_ids: F,
        ) -> Result<Self::ComputeState, metal2vulkan_runtime::Error>
        where
            F: FnOnce(
                &[metal2vulkan_runtime::NumberedSampler],
            ) -> Result<Vec<u32>, metal2vulkan_runtime::Error>,
        {
            sampler_ids(&[])?;
            self.record_pipeline(false);
            Ok(MockState {
                counts: Arc::clone(&self.counts),
                render: false,
            })
        }

        fn new_render_pipeline_state<F>(
            &self,
            _descriptor: &RenderPipelineDescriptor,
            sampler_ids: F,
        ) -> Result<Self::RenderState, metal2vulkan_runtime::Error>
        where
            F: FnOnce(
                &[metal2vulkan_runtime::NumberedSampler],
            ) -> Result<Vec<u32>, metal2vulkan_runtime::Error>,
        {
            sampler_ids(&[])?;
            self.record_pipeline(true);
            Ok(MockState {
                counts: Arc::clone(&self.counts),
                render: true,
            })
        }

        fn quiesce(&self, _timeout: Duration) -> bool {
            true
        }

        fn metrics(&self) -> metal2vulkan_runtime::Metrics {
            *self.counts.metrics.lock().unwrap()
        }
    }

    fn test_library() -> Library {
        let bytes = include_str!("test_air.hex")
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>();
        let bytes = (0..bytes.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&bytes[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        Library::from_air(&bytes).unwrap()
    }

    fn test_budget() -> Budget {
        Budget::with_deadline(Some(Instant::now() + Duration::from_secs(20)))
    }

    #[test]
    fn runtime_compute_and_render_own_lowering_and_report_cache_counts() {
        let library = test_library();
        let kernel = library.function("probe_test_kernel").unwrap();
        let vertex = library.function("probe_test_vertex").unwrap();
        let compute =
            ComputePipelineDescriptor::new(StageSource::Function(FunctionDescriptor::new(kernel)));
        let render =
            RenderPipelineDescriptor::new(StageSource::Function(FunctionDescriptor::new(vertex)));
        let runtime = MockRuntime::default();
        let backend = Backend::Runtime {
            runtime: runtime.clone(),
            next: AtomicU32::new(1),
        };
        let budget = test_budget();

        for _ in 0..2 {
            assert!(
                backend
                    .compile_compute(&compute, &budget)
                    .unwrap()
                    .is_some()
            );
            assert!(backend.compile_render(&render, &budget).unwrap().is_some());
        }

        assert_eq!(runtime.counts.compute_created.load(Ordering::Relaxed), 2);
        assert_eq!(runtime.counts.render_created.load(Ordering::Relaxed), 2);
        assert_eq!(runtime.counts.compute_finished.load(Ordering::Relaxed), 2);
        assert_eq!(runtime.counts.render_finished.load(Ordering::Relaxed), 2);
        let metrics = runtime.metrics();
        assert_eq!(metrics.pipelines_created, 4);
        assert_eq!(metrics.translations, 2);
        assert_eq!(metrics.translations_loaded, 2);
    }

    #[test]
    fn failure_source_distinguishes_runtime_typed_errors_from_translation() {
        use metal2vulkan::error::{Feature, Unsupported};
        use metal2vulkan_runtime::Error as RuntimeError;

        let errors = [
            (
                Fail::Runtime(RuntimeError::Unsupported(
                    metal2vulkan_runtime::Gap::ImageblockLength,
                )),
                "unsupported",
            ),
            (
                Fail::Runtime(RuntimeError::Limit(metal2vulkan_runtime::Limit::BlockIds)),
                "limit",
            ),
            (
                Fail::Runtime(RuntimeError::Translation {
                    error: Error::NeedsInput(RuntimeInput::TileAttachments),
                    functions: Box::from(["probe_test_kernel".to_string()]),
                }),
                "needs_input",
            ),
        ];
        for (failure, expected_class) in errors {
            assert_eq!(failure.source(), "runtime");
            assert_eq!(failure.class(), expected_class);
        }

        let translator = Fail::Translator(Error::Unsupported(Unsupported::not_implemented(
            Feature::Recursion,
        )));
        assert_eq!(translator.source(), "translator");
        assert_eq!(translator.class(), "unsupported");
    }

    #[test]
    fn vertex_formats_cover_scalar_and_vector_attributes() {
        use DataType as D;
        use VertexFormat as V;
        let cases = [
            (D::Float, V::Float),
            (D::Float2, V::Float2),
            (D::Float3, V::Float3),
            (D::Float4, V::Float4),
            (D::Half, V::Half),
            (D::Half2, V::Half2),
            (D::Half3, V::Half3),
            (D::Half4, V::Half4),
            (D::Int, V::Int),
            (D::Int2, V::Int2),
            (D::Int3, V::Int3),
            (D::Int4, V::Int4),
            (D::UInt, V::UInt),
            (D::UInt2, V::UInt2),
            (D::UInt3, V::UInt3),
            (D::UInt4, V::UInt4),
            (D::Short, V::Short),
            (D::Short2, V::Short2),
            (D::Short3, V::Short3),
            (D::Short4, V::Short4),
            (D::UShort, V::UShort),
            (D::UShort2, V::UShort2),
            (D::UShort3, V::UShort3),
            (D::UShort4, V::UShort4),
            (D::Char, V::Char),
            (D::Char2, V::Char2),
            (D::Char3, V::Char3),
            (D::Char4, V::Char4),
            (D::UChar, V::UChar),
            (D::UChar2, V::UChar2),
            (D::UChar3, V::UChar3),
            (D::UChar4, V::UChar4),
        ];
        for (data_type, expected) in cases {
            assert_eq!(vertex_format(data_type).unwrap(), expected);
        }
    }

    #[test]
    fn unsupported_vertex_types_are_recorded_refusals() {
        for data_type in [
            DataType::Bool,
            DataType::Float2x2,
            DataType::Long,
            DataType::BFloat,
        ] {
            assert!(matches!(
                vertex_format(data_type),
                Err(Fail::UnsupportedAttribute { .. })
            ));
        }
    }

    #[test]
    fn stdout_errors_are_not_discarded() {
        struct BrokenPipe;
        impl Write for BrokenPipe {
            fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert!(write_line(&mut BrokenPipe, "{}").is_err());
    }

    #[test]
    fn runtime_totals_report_lowered_and_loaded_separately() {
        let mut metrics = metal2vulkan_runtime::Metrics::default();
        metrics.translations = 3;
        metrics.translations_loaded = 7;
        metrics.pipelines_created = 11;
        metrics.pipeline_creation_nanos = 13_000_000;
        let line = runtime_totals_line(&metrics, 5);
        assert!(line.contains("\"translations\":3"));
        assert!(line.contains("\"translations_loaded\":7"));
        assert!(line.contains("\"pipelines_created\":11"));
    }

    #[test]
    fn runtime_tile_fallback_is_an_explicit_skip() {
        assert_eq!(outcome_class(TILE_RUNTIME_SKIP), "skipped");
        assert!(!TILE_RUNTIME_SKIP.starts_with("tile pipeline"));
    }
}

from pathlib import Path
import sys,json,traceback,hashlib,time
root=Path("/work/continuation-20261127-triline-unixnu/xnu-fileset-next-11e00")
out=root/"attempt027"
out.mkdir(exist_ok=False)
upstream=Path("/work/continuation-20261127-triline-unixnu/xnu-fileset-next-11e00/upstream-apfs023")
sys.path[:0]=[str(root/"repo/scripts"),str(upstream)]
raw_path=Path("/work/continuation-20261127-triline-unixnu/provider-assets-cf805-001/kernel/24A446__iPad17,3/kernelcache.release.iPad17,1_2_3_4")
native_path=Path("/work/continuation-20261127-triline-unixnu/xnu-fileset-next-11e00/native-uaccess001/kernel.fileset-input.macho")
reference_path=Path("/work/continuation-20261127-triline-unixnu/xnu-fileset-next-11e00/attempt005/comparison.chained.macho")
report=dict(started=time.time(),status="running",kernel_executed=False)
try:
 from build_route_a_fileset import emit
 from load_route_a_fileset import run as load
 from types import SimpleNamespace
 import fileset_match as matching
 match_actual=matching.match_images
 def match_images(*args,**kwargs):
  result=match_actual(*args,**kwargs)
  if kwargs.get('native_entry') is not None:
   name='reference-map-'+result['inputs']['native_sha256'][:8]+'.json'
   (out/name).write_text(json.dumps(result,indent=2)+'\n')
  return result
 matching.match_images=match_images
 from route_a_fileset_providers import conversion_edits
 from fileset_emit import dependency_closure,inline_data_ranges
 from kc_image import Image
 raw,native,reference=(p.read_bytes() for p in (raw_path,native_path,reference_path))
 report["inputs"]=[dict(path=str(p),size=len(b),sha256=hashlib.sha256(b).hexdigest()) for p,b in zip((raw_path,native_path,reference_path),(raw,native,reference))]
 assert report["inputs"][0]["sha256"]=="38e6d9fa5f789b8228f4617ef4c6d2a3fd8ab564abdc9b62920f1db53fc1780a"
 assert report["inputs"][2]["sha256"]=="bf06b15f09feeefb841ef04b31164e4d12ec87edeaa5f1a439b55f3f149c0e38"
 roots=["com.apple.security.AppleImage4","com.apple.driver.AppleMobileFileIntegrity","com.apple.security.Image4","com.apple.filesystems.apfs","com.apple.kec.pthread"]
 additional_path=root/'mac27-reference001/kernelcache.release.mac16j.raw'
 additional=additional_path.read_bytes();digest=hashlib.sha256(additional).hexdigest()
 assert digest=='753f8c8cf712ed2250feeb813096a5b8645844c2c5bb0a895d34c84c09d88916'
 report['inputs'].append(dict(path=str(additional_path),size=len(additional),sha256=digest))
 assert report['inputs'][1]['sha256']=='229d645c81252c03f49756e23c86f8aeb604bcff87d609920b57075c67beb09f'
 print('FRESH_MAPPING_STARTED',flush=True)
 mapping=match_images(raw,native,reference_data=reference,pure_leaves=False,additional_reference_data=[additional])
 (out/"map.json").write_text(json.dumps(mapping,indent=2)+"\n")
 report["mapping_stats"]=mapping["stats"]
 print('FRESH_MAPPING_COMPLETE',mapping['stats'],flush=True)
 image,emission=emit(raw,native,mapping,roots,upstream,early_security_init={"com.apple.driver.AppleMobileFileIntegrity":0xfffffe00092551ac})
 (out/"emission.json").write_text(json.dumps(emission,indent=2)+"\n")
 report["status"]=emission["status"]
 report["emitted_bytes"]=len(image) if image else 0
 print('STRICT_EMISSION_COMPLETE',emission['status'],report['emitted_bytes'],flush=True)
 if image is not None:
  candidate=out/"kernelcache.plain.macho";candidate.write_bytes(image)
  emission.update(candidate_written=True,output=str(candidate));(out/"emission.json").write_text(json.dumps(emission,indent=2)+"\n")
  report["ordinary_loader"]=load(SimpleNamespace(output=out/"ordinary-loader",kernelcache=candidate,sources=Path("/work/route-a-loader-20261124/attempt-003/sources"),cc="cc"))
except BaseException as e:
 report["error"]=repr(e)
 report["status"]="failed"
 traceback.print_exc()
finally:
 report["finished"]=time.time()
 (out/"result.json").write_text(json.dumps(report,indent=2)+"\n")
 print(json.dumps(report,indent=2),flush=True)

if report.get("status") == "failed": raise SystemExit(1)

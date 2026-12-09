"""Offline CPU/disk benchmarks against the installed, patched engine; no radio or test peer."""
import argparse, hashlib, io, json, platform, random, statistics, sys, tempfile, time
from pathlib import Path
p = argparse.ArgumentParser()
p.add_argument("engine", type=Path)
p.add_argument("--rounds", type=int, default=7)
p.add_argument("--output", type=Path, required=True)
a = p.parse_args()
sys.path.insert(0, str(a.engine.resolve()))
import cpio, transfer
rng = random.Random(1792)
n = 8 * 1024 * 1024
text = b"".join(b'{"peer":%d,"name":"sample file","progress":%d}\n' % (i, i % 101)
                for i in range(200000))[:n]
media = rng.randbytes(n)
mixed = (media[:1<<20] + text[:1<<20]) * 4
def encode(data):
    return b"".join(transfer.encode_dvzip(data[i:i+524288] for i in range(0,len(data),524288)))
def archive(items):
    return b"".join(cpio.write_archive((name, cpio.FILE_MODE, len(data), 0, [data]) for name,data in items))
many = archive([(f"photo-{i}.txt", b"x"*64) for i in range(2048)])
one = archive([("video.bin", media)])
wire = encode(one)
def scan(data):
    s = cpio.TrailerScanner()
    for i in range(0,len(data),65536): s.feed(memoryview(data)[i:i+65536])
    assert s.complete
def disk():
    with tempfile.TemporaryDirectory() as td:
        transfer.store_upload(io.BytesIO(wire), td, "offline", transfer.ReceiveBudget(td, 10))
        assert hashlib.sha256((Path(td)/"video.bin").read_bytes()).digest() == expected
expected = hashlib.sha256(media).digest()
cases = {**{f"send/{key}": (lambda data=d: encode(data)) for key,d in
            [("json",text),("media",media),("mixed",mixed)]},
         "scan/2048-small-files":lambda: scan(many), "scan/one-large-file":lambda:scan(one),
         "receive/disk+verify":disk}
res = {"python":sys.version, "platform":platform.platform(), "samples_ms":{},
       "encoded_bytes":{k:len(encode(v)) for k,v in [("json",text),("media",media),("mixed",mixed)]}}
for fn in cases.values(): fn()
for _ in range(a.rounds):
    keys = list(cases); rng.shuffle(keys)
    for k in keys:
        t = time.perf_counter_ns(); cases[k](); dt = (time.perf_counter_ns()-t)/1e6
        res["samples_ms"].setdefault(k,[]).append(dt)
res["median_ms"] = {k:statistics.median(v) for k,v in res["samples_ms"].items()}
a.output.write_text(json.dumps(res,indent=2),encoding="utf-8")
print(json.dumps(res["median_ms"], indent=2))

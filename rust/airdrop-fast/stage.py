"""Apply native hooks only to the matching staged engine; never touch an installed app."""
from pathlib import Path
import sys
root = Path(sys.argv[1])
def edit(file, replacements):
    p = root / file
    data = p.read_text(encoding="utf-8")
    for old,new in replacements:
        if new in data: continue
        if data.count(old) != 1: raise SystemExit(f"{file}: unexpected upstream layout")
        data=data.replace(old,new,1)
    p.write_text(data,encoding="utf-8")

edit("cpio.py", [("import stat\n", """import stat
import nekodrop_fast as _fast
"""), ("            take = min(self._want", """            if (not self._held and len(view) >= 76
                    and self._stage == self._on_magic):
                used, skip, seen = _fast.scan_prefix(view)
                if used:
                    self._skip, self._trailer_seen = skip, seen
                    view = view[used:]
                    continue
            take = min(self._want""")])
edit("transfer.py", [("def encode_dvzip(pieces):", """def encode_dvzip(pieces):
    encoder = cpio._fast.Encoder()
    for piece in pieces:
        # Bound transient output and retain one DVZip block per HTTP chunk.
        if isinstance(piece, bytes) and len(piece) <= IO_CHUNK_BYTES:
            yield from encoder.feed(piece)
        else:
            view = memoryview(piece)
            for i in range(0, len(view), IO_CHUNK_BYTES):
                yield from encoder.feed(bytes(view[i:i + IO_CHUNK_BYTES]))
    yield from encoder.finish()


def _python_encode_dvzip(pieces):""")])

p=root / 'transfer.py'
s=p.read_text(encoding='utf-8')
if 'def _python_encode_dvzip(' in s:
    a=s.index('def _python_encode_dvzip('); b=s.index('def decode_dvzip(',a)
    p.write_text(s[:a]+s[b:],encoding='utf-8')

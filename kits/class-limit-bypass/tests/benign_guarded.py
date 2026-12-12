# Benign sample: guarded archive handling
import zipfile
import io

MAX_EXTRACT_BYTES = 50 * 1024 * 1024
MAX_MEMBERS = 100

def safe_extract(data: bytes, dest: str):
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            raise ValueError("too many members")
        total = sum(i.file_size for i in infos)
        if total > MAX_EXTRACT_BYTES:
            raise ValueError("expansion too large")
        zf.extractall(dest)

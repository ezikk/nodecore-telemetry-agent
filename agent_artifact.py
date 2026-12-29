"""Reproducible, dependency-free zipapp built only from the reviewed checkout."""

from io import BytesIO
from pathlib import Path
from zipfile import ZipFile, ZipInfo


def build_agent() -> bytes:
    root = Path(__file__).parent / "telemetry_agent"
    files = ("__init__.py", "__main__.py", "collect.py", "spool.py", "transport.py")
    output = BytesIO()
    with ZipFile(output, "w") as archive:
        def add(name: str, data: str):
            info = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data.encode("utf-8"))

        add("__main__.py", "from telemetry_agent.__main__ import main\nmain()\n")
        for filename in files:
            path = root / filename
            if path.is_symlink() or not path.is_file() or path.resolve().parent != root.resolve():
                raise ValueError("invalid_agent_source")
            add("telemetry_agent/" + filename, path.read_text(encoding="utf-8"))
    return output.getvalue()

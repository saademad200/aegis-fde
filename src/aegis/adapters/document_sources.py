"""Read a folder of Markdown, plain-text and PDF files into `SourceDocument`s.

PDF support is optional (`uv sync --extra pdf`) and imported only when a PDF is read, so the
web process never loads it. It extracts the PDF's text layer only: a scanned PDF has none and
is reported as skipped, because OCR is not part of the kit.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from aegis.domain.documents import (
    MAX_TITLE_CHARS,
    MediaType,
    SourceDocument,
    markdown_title,
)

MEDIA_TYPES: Final[dict[str, MediaType]] = {
    ".md": "text/markdown",
    ".markdown": "text/markdown",
    ".txt": "text/plain",
    ".pdf": "application/pdf",
}
MAX_FILE_BYTES: Final = 10 * 1024 * 1024
PDF_EXTRA_HINT: Final = "PDF files need the optional extra: run `uv sync --extra pdf`"
_SEPARATORS: Final = re.compile(r"[-_]+")


class SourceReadError(Exception):
    """A file that cannot become a document. The message says why, in plain words."""


@dataclass(frozen=True, slots=True)
class SkippedFile:
    path: str
    reason: str


def read_folder(
    root: Path, *, max_file_bytes: int = MAX_FILE_BYTES
) -> tuple[list[SourceDocument], list[SkippedFile]]:
    """Every supported file under `root`, in path order. Hidden files and symlinks are skipped.

    A document's `external_ref` is its path relative to `root`, so re-ingesting the same
    folder updates documents in place. `root` may also be a single file.
    """
    if not root.exists():
        raise SourceReadError(f"{root} does not exist")
    if root.is_file():
        files = [(root, root.name)]
    else:
        files = [
            (path, path.relative_to(root).as_posix())
            for path in sorted(root.rglob("*"))
            if path.is_file()
            and not path.is_symlink()
            and not any(part.startswith(".") for part in path.relative_to(root).parts)
        ]
    documents: list[SourceDocument] = []
    skipped: list[SkippedFile] = []
    for path, ref in files:
        if path.suffix.lower() not in MEDIA_TYPES:
            skipped.append(SkippedFile(ref, f"unsupported file type {path.suffix or '(none)'}"))
            continue
        try:
            documents.append(read_file(path, ref, max_file_bytes=max_file_bytes))
        except SourceReadError as exc:
            skipped.append(SkippedFile(ref, str(exc)))
    return documents, skipped


def read_file(
    path: Path, external_ref: str, *, max_file_bytes: int = MAX_FILE_BYTES
) -> SourceDocument:
    media_type = MEDIA_TYPES.get(path.suffix.lower())
    if media_type is None:
        raise SourceReadError(f"unsupported file type {path.suffix or '(none)'}")
    size = path.stat().st_size
    if size > max_file_bytes:
        raise SourceReadError(f"{size} bytes, over the {max_file_bytes}-byte limit per file")
    if media_type == "application/pdf":
        title, pages = _read_pdf(path)
    else:
        try:
            text = path.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError as exc:
            raise SourceReadError("not UTF-8 text") from exc
        pages = (_clean(text),)
        title = (markdown_title(pages[0]) if media_type == "text/markdown" else None) or ""
    if not any(page.strip() for page in pages):
        raise SourceReadError(
            "no text layer (a scanned PDF needs OCR, which the kit does not include)"
            if media_type == "application/pdf"
            else "empty file"
        )
    return SourceDocument(
        external_ref=external_ref,
        title=(title.strip() or _title_from_name(path))[:MAX_TITLE_CHARS],
        pages=pages,
        media_type=media_type,
    )


def _read_pdf(path: Path) -> tuple[str, tuple[str, ...]]:
    try:
        from pypdf import PdfReader
        from pypdf.errors import PdfReadError
    except ImportError as exc:  # the optional extra is not installed
        raise SourceReadError(PDF_EXTRA_HINT) from exc
    try:
        reader = PdfReader(path)
        if reader.is_encrypted:
            raise SourceReadError("encrypted PDF")
        pages = tuple(_clean(page.extract_text() or "") for page in reader.pages)
        title = str(reader.metadata.title or "") if reader.metadata is not None else ""
    except PdfReadError as exc:
        raise SourceReadError(f"unreadable PDF ({exc})") from exc
    return title, pages


def _clean(text: str) -> str:
    # Postgres TEXT cannot hold NUL bytes, and line endings should not affect the digest.
    return text.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")


def _title_from_name(path: Path) -> str:
    words = _SEPARATORS.sub(" ", path.stem).strip()
    return words[:1].upper() + words[1:] if words else path.name

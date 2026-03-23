"""Safe file handling for uploads."""
from __future__ import annotations
from pathlib import Path
from app.core.logging import get_logger
from app.core.security import hash_bytes, sanitize_filename, validate_upload_size

logger = get_logger(__name__)


async def save_upload_safely(
    content: bytes,
    original_filename: str | None,
    storage_filename: str,
    upload_dir: Path,
) -> Path:
    """Validate size, prevent path traversal, write to disk."""
    validate_upload_size(len(content))
    safe_dir = upload_dir.resolve()
    target = (safe_dir / storage_filename).resolve()
    if not str(target).startswith(str(safe_dir)):
        logger.error("path_traversal_attempt", filename=storage_filename)
        raise ValueError("Path traversal attempt detected")
    safe_dir.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    logger.info("upload_saved", original=sanitize_filename(original_filename),
                storage=storage_filename, size=len(content), hashes=hash_bytes(content))
    return target


def delete_upload(storage_path: str | Path | None) -> None:
    if not storage_path:
        return
    try:
        Path(storage_path).unlink(missing_ok=True)
    except OSError as e:
        logger.warning("upload_delete_failed", path=str(storage_path), error=str(e))

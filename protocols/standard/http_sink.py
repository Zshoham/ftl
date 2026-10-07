"""Streaming HTTP PUT sink for a trusted, isolated benchmark lab.

python -m protocols.standard.http_sink --bind 127.0.0.1:8080 --output received [--staging DIR]

No authentication, TLS, or public-service hardening. Never expose this helper to
an untrusted network. Content-Length is required; PUT atomically replaces files.
Each body is written to a temporary file, in ``--staging`` (on the output's
filesystem) or else beside its destination, fsynced and renamed into place.
Destination paths are opened descriptor-relative without following symlinks.
"""
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import socket
import uuid
from urllib.parse import unquote, urlsplit

from ftlbench.api import open_destination


class UploadHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    def log_message(self, format, *args):
        pass  # Do not log filenames or arbitrary peer-supplied strings.

    def do_PUT(self):
        parent = None
        temporary = None
        try:
            assert isinstance(self.server, UploadServer)
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal():
                raise ValueError("exactly one decimal Content-Length is required")
            if self.headers.get("Transfer-Encoding") is not None:
                raise ValueError("chunked requests are not supported")
            length = int(lengths[0])
            if length > self.server.max_file_bytes:
                self.close_connection = True
                self.send_error(413)
                return
            parsed = urlsplit(self.path)
            if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment or not parsed.path.startswith("/"):
                raise ValueError("invalid destination URL")
            name = unquote(parsed.path[1:], errors="strict")
            parent, leaf = open_destination(self.server.root_fd, name)
            staging = parent if self.server.staging_fd is None else self.server.staging_fd
            temporary = ".http-upload-" + uuid.uuid4().hex
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=staging)
            with os.fdopen(fd, "wb") as body:
                remaining = length
                while remaining:
                    block = self.rfile.read(min(256 * 1024, remaining))
                    if not block:
                        raise ConnectionError("incomplete request body")
                    body.write(block)
                    remaining -= len(block)
                body.flush()
                os.fsync(body.fileno())
            # PUT replaces the named file atomically without following a
            # pre-existing leaf symlink. Parent components remain no-follow.
            os.replace(temporary, leaf, src_dir_fd=staging, dst_dir_fd=parent)
            temporary = None
            os.fsync(parent)
            self.send_response(201)
            self.send_header("Content-Length", "0")
            self.end_headers()
        except (OSError, ValueError) as exc:
            self.close_connection = True
            try:
                self.send_error(409 if isinstance(exc, FileExistsError) else 400)
            except OSError:
                pass
        finally:
            if temporary is not None:
                try:
                    os.unlink(temporary, dir_fd=staging)
                except OSError:
                    pass
            if parent is not None:
                os.close(parent)


class UploadServer(HTTPServer):
    def __init__(self, address, output: Path, max_file_bytes=1024**3, staging: Path | None = None):
        output.mkdir(parents=True, exist_ok=True)
        self.root_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.staging_fd = None
        self.max_file_bytes = max_file_bytes
        try:
            if staging is not None:
                staging.mkdir(parents=True, exist_ok=True)
                self.staging_fd = os.open(staging, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                if os.fstat(self.staging_fd).st_dev != os.fstat(self.root_fd).st_dev:
                    raise ValueError("the staging directory must be on the output's filesystem")
            super().__init__(address, UploadHandler)
        except BaseException:
            self._close_directories()
            raise

    def _close_directories(self):
        for name in ("root_fd", "staging_fd"):
            fd = getattr(self, name)
            setattr(self, name, None)
            if fd is not None:
                os.close(fd)

    def server_close(self):
        super().server_close()
        self._close_directories()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m protocols.standard.http_sink", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bind", default="127.0.0.1:8080")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--staging", type=Path, help="directory for unfinished uploads, on the output's filesystem")
    parser.add_argument("--max-file-bytes", type=int, default=1024**3)
    args = parser.parse_args(argv)
    if args.max_file_bytes < 0:
        parser.error("--max-file-bytes must be nonnegative")
    try:
        host, port = args.bind.rsplit(":", 1)
        address = (socket.gethostbyname(host), int(port))
        with UploadServer(address, args.output, args.max_file_bytes, args.staging) as server:
            print(f"Listening on {server.server_address[0]}:{server.server_address[1]}", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

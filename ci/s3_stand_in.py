#!/usr/bin/env python3
"""An S3 that behaves like the real one, for the tests of publishing scripts.

A stand-in for `aws` or `deb-s3` that accepts every call proves that a script
makes the calls its author expected, not that S3 takes them. Here the REAL
clients (aws, deb-s3, curl) run, unmodified, against a local server that
answers as S3 does:

- Real host names. The server is an HTTPS proxy on 127.0.0.1 with a throwaway
  certificate authority. The clients resolve their endpoint as they do live
  (`<bucket>.s3.<region>.amazonaws.com`, or the global `<bucket>.s3.amazonaws.com`
  a client without a region uses) and follow, or fail to follow, a redirect as
  they do live. Any other host is refused: a test never reaches the network.
- The bucket's region. A request signed for another region answers 400
  AuthorizationHeaderMalformed, one sent to another region's host 301
  PermanentRedirect, with the right region in the body. A HEAD answer has no
  body, so a client that starts with a HEAD learns nothing and fails.
- Rights. A signed request may do what RIGHTS lists and nothing else: reading
  an object's tags is refused, as any right a publishing account does not
  need. An unsigned request reads the objects written `public-read` and
  nothing else, and a missing key answers it 403, not 404.
- Conditional writes: If-None-Match, If-Match, and a copy's source condition.
- Multipart uploads and copies, with S3's part size rule and its ETag.
- What it does not know, it refuses (501 NotImplemented): an unknown
  operation, parameter or x-amz- header never passes silently. Teach it the
  real behaviour of S3 first (the API reference), then use the option.

Not modelled: the signature itself (only the key id, the region and the
service of the credential are read), bucket policies, versioning, encryption
keys, and S3's own failures (500, 503).

Usage:
  s3_stand_in.py serve --dir DIR --env-file FILE [--bucket NAME[=REGION]]...
      Serves until it is stopped. FILE appears once the server answers; it is
      a shell file that exports what the clients need (proxy, certificate,
      test credentials). It exports no region: the script under test, or its
      workflow, names it.
  s3_stand_in.py run --dir DIR [--bucket NAME[=REGION]]... -- COMMAND...
      Serves while COMMAND runs with that environment; exits with its status.

  DIR/objects/<bucket>/<key>   the objects, plain files. A test may put a file
                               there itself: it reads as a public-read object.
  DIR/requests.log             one line per request: <who> <operation>
                               <bucket>/<key> <status> [<code>] [acl=<acl>]
  Default bucket: edamame in eu-west-1.

Python 3.9+, standard library, and the openssl command. One identical copy per
repository that publishes (ci/s3_stand_in.py, with ci/test_s3_stand_in.py).
"""

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import shlex
import signal
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import zlib
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler
from xml.sax.saxutils import escape

ACCESS_KEY = "AKIASTANDINFORTESTS0"
SECRET_KEY = "stand-in-secret-for-tests-only"  # not a credential of anything
USER_ARN = "arn:aws:iam::000000000000:user/publisher"
DEFAULT_BUCKETS = {"edamame": "eu-west-1"}
REGIONS = ("eu-west-1", "us-east-1", "eu-west-3", "eu-central-1", "us-west-2")

# What the signed account may do, each from a step that does it: the uploads
# (PutObject, and PutObjectAcl for `--acl public-read`; a multipart upload
# needs no other right), the lock files read and removed (GetObject,
# DeleteObject), the package sync and the 404 that says "no such key" to
# deb-s3 and to the apk lock (ListBucket: without it S3 answers 403).
RIGHTS = {
    "s3:PutObject",
    "s3:PutObjectAcl",
    "s3:GetObject",
    "s3:DeleteObject",
    "s3:ListBucket",
}

ACLS = {"private", "public-read"}
MIN_PART = 5 * 1024 * 1024
KNOWN_HEADERS = {
    "x-amz-date",
    "x-amz-content-sha256",
    "x-amz-acl",
    "x-amz-copy-source",
    "x-amz-copy-source-if-match",
    "x-amz-copy-source-range",
    "x-amz-metadata-directive",
    "x-amz-checksum-mode",
    "x-amz-sdk-checksum-algorithm",
    "x-amz-checksum-algorithm",
    "x-amz-checksum-type",
    "x-amz-trailer",
    "x-amz-decoded-content-length",
    "x-amz-user-agent",
    "x-amz-mp-object-size",
    "x-amz-security-token",
}
CHECKSUM_HEADER = re.compile(r"^x-amz-checksum-(crc32|crc32c|crc64nvme|sha1|sha256)$")
LIST_PARAMS = {
    "list-type",
    "prefix",
    "delimiter",
    "encoding-type",
    "max-keys",
    "continuation-token",
    "start-after",
    "fetch-owner",
}


class S3Error(Exception):
    """An answer S3 gives instead of the operation's own."""

    def __init__(self, status, code, message, extra=None, headers=None):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
        self.extra = extra or {}
        self.headers = headers or {}


def unknown(what):
    return S3Error(
        501,
        "NotImplemented",
        f"this S3 stand-in does not know {what}: model what S3 does with it first",
    )


class Store:
    """The objects (plain files) and what S3 keeps beside them."""

    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.lock = threading.RLock()
        self.uploads = {}
        self.upload_count = 0
        os.makedirs(os.path.join(self.root, "objects"), exist_ok=True)

    def _path(self, kind, bucket, key):
        parts = key.split("/")
        if not key or any(p in ("", ".", "..") for p in parts):
            raise unknown(f"the key {key!r}")
        return os.path.join(self.root, kind, bucket, *parts)

    def get(self, bucket, key):
        """The object's metadata with its path, or None."""
        path = self._path("objects", bucket, key)
        if not os.path.isfile(path):
            return None
        stat = os.stat(path)
        meta = {}
        try:
            with open(self._path("meta", bucket, key) + ".json", encoding="utf-8") as f:
                meta = json.load(f)
        except FileNotFoundError:
            pass
        # A file a test put there, or changed: no metadata of ours.
        if meta.get("mtime_ns") != stat.st_mtime_ns or meta.get("size") != stat.st_size:
            with open(path, "rb") as f:
                etag = hashlib.md5(f.read()).hexdigest()
            meta = {"etag": etag, "acl": "public-read", "type": "binary/octet-stream", "user": {}}
        meta.update(path=path, size=stat.st_size, mtime=stat.st_mtime)
        return meta

    def put(self, bucket, key, body, acl, ctype, user, etag=None):
        path = self._path("objects", bucket, key)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.stand-in-{threading.get_ident()}"
        with open(tmp, "wb") as f:
            f.write(body)
        os.replace(tmp, path)
        stat = os.stat(path)
        meta = {
            "etag": etag or hashlib.md5(body).hexdigest(),
            "acl": acl,
            "type": ctype or "binary/octet-stream",
            "user": user,
            "size": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
        }
        mpath = self._path("meta", bucket, key) + ".json"
        os.makedirs(os.path.dirname(mpath), exist_ok=True)
        with open(mpath, "w", encoding="utf-8") as f:
            json.dump(meta, f)
        return meta["etag"]

    def delete(self, bucket, key):
        for path in (
            self._path("objects", bucket, key),
            self._path("meta", bucket, key) + ".json",
        ):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass

    def keys(self, bucket):
        base = os.path.join(self.root, "objects", bucket)
        found = []
        for folder, _, files in os.walk(base):
            for name in files:
                rel = os.path.relpath(os.path.join(folder, name), base)
                found.append(rel.replace(os.sep, "/"))
        return sorted(found, key=lambda k: k.encode())


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AmazonS3"
    sys_version = ""
    tunnel = None

    def log_message(self, *args):
        pass

    # --- the proxy ---------------------------------------------------------

    def do_CONNECT(self):
        host, _, port = self.path.rpartition(":")
        if port != "443" or not self.server.parse_host(host):
            self.server.record("-", "CONNECT", self.path, 403, "refused: not an S3 host")
            self.send_response(403, "Not an S3 host of this stand-in")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            return
        self.send_response(200, "Connection established")
        self.end_headers()
        self.wfile.flush()
        try:
            tls = self.server.tls.wrap_socket(self.connection, server_side=True)
        except (ssl.SSLError, OSError):
            # A client that does not trust the test authority hangs up here.
            self.server.record("-", "CONNECT", self.path, 0, "TLS handshake refused")
            self.close_connection = True
            return
        self.connection = tls
        self.rfile = tls.makefile("rb", -1)
        self.wfile = tls.makefile("wb", 0)
        self.tunnel = host
        self.close_connection = False

    def finish(self):
        super().finish()
        if self.tunnel is not None:
            self.connection.close()

    def _s3(self):
        if self.tunnel is None:
            self.server.record("-", self.command, self.path, 403, "refused: not HTTPS")
            self._answer(403, {}, b"only HTTPS requests to S3 hosts pass here\n")
            return
        self.who, self.op, self.name, self.note = "anonymous", self.command, "", ""
        try:
            self._handle()
        except S3Error as e:
            self._error(e)

    do_GET = do_HEAD = do_PUT = do_POST = do_DELETE = _s3

    # --- answers -----------------------------------------------------------

    def _answer(self, status, headers, body=b"", length=None):
        self.send_response(status)
        self.send_header("x-amz-request-id", "STANDIN0000000000")
        self.send_header("x-amz-id-2", "stand-in")
        for name, value in headers.items():
            self.send_header(name, value)
        if status != 204 and "Content-Length" not in headers:
            self.send_header("Content-Length", str(len(body) if length is None else length))
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def _done(self, status, headers=None, body=b"", length=None):
        self.server.record(self.who, self.op, self.name, status, self.note)
        self._answer(status, headers or {}, body, length)

    def _xml(self, status, root, inner, headers=None):
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<{root} xmlns="http://s3.amazonaws.com/doc/2006-03-01/">{inner}</{root}>'
        ).encode()
        self._done(status, {"Content-Type": "application/xml", **(headers or {})}, body)

    def _error(self, e):
        inner = f"<Code>{escape(e.code)}</Code><Message>{escape(str(e))}</Message>"
        for name, value in e.extra.items():
            inner += f"<{name}>{escape(value)}</{name}>"
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f"<Error>{inner}<RequestId>STANDIN</RequestId><HostId>stand-in</HostId></Error>"
        ).encode()
        # A HEAD answer has no body: the client sees the status alone.
        if self.command == "HEAD":
            body = b""
        self.server.record(self.who, self.op, self.name, e.status, e.code)
        self._answer(e.status, {"Content-Type": "application/xml", **e.headers}, body)

    # --- the request -------------------------------------------------------

    def _body(self):
        """The payload, decoded from aws-chunked and checked against its hash."""
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            raw = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0], 16)
                raw += self.rfile.read(size)
                self.rfile.readline()
                if size == 0:
                    break
        else:
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        sums = {
            m.group(1): self.headers[h].strip()
            for h in self.headers
            if (m := CHECKSUM_HEADER.match(h.lower()))
        }
        if self.headers.get("x-amz-content-sha256", "").startswith("STREAMING-"):
            body, rest = b"", raw
            while True:
                line, _, rest = rest.partition(b"\r\n")
                size = int(line.split(b";")[0], 16)
                if size == 0:
                    break
                body, rest = body + rest[:size], rest[size + 2 :]
            for line in rest.split(b"\r\n"):
                name, _, value = line.decode("ascii", "replace").partition(":")
                m = CHECKSUM_HEADER.match(name.strip().lower())
                if m:
                    sums[m.group(1)] = value.strip()
        else:
            body = raw
        self._check_payload(body, sums)
        return body

    def _check_payload(self, body, sums):
        signed = self.headers.get("x-amz-content-sha256", "")
        if re.fullmatch(r"[0-9a-f]{64}", signed) and hashlib.sha256(body).hexdigest() != signed:
            raise S3Error(400, "XAmzContentSHA256Mismatch", "the payload is not the one signed")
        md5 = self.headers.get("Content-MD5")
        if md5:
            try:
                want = base64.b64decode(md5.strip(), validate=True)
            except binascii.Error:
                want = b""
            if want != hashlib.md5(body).digest():
                raise S3Error(400, "BadDigest", "The Content-MD5 you specified did not match what we received.")
        got = {
            "crc32": lambda: zlib.crc32(body).to_bytes(4, "big"),
            "sha1": lambda: hashlib.sha1(body).digest(),
            "sha256": lambda: hashlib.sha256(body).digest(),
        }
        for name, value in sums.items():
            if name in got and base64.b64encode(got[name]()).decode() != value:
                raise S3Error(400, "BadDigest", f"The {name} you specified did not match the calculated checksum.")

    def _handle(self):
        body = self._body()
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        query = {k: v[0] for k, v in query.items() if k != "x-id"}  # the SDKs' operation label
        path = urllib.parse.unquote(url.path).lstrip("/")
        # The Host header names the bucket, the connection the region reached:
        # deb-s3 keeps the first Host when it follows a region error.
        named = self.server.parse_host(self.headers.get("Host", "").split(":")[0])
        if named is None:
            raise unknown("a Host header that is not an S3 host")
        bucket, host_region = named[0], self.server.parse_host(self.tunnel)[1]
        if bucket is None:
            bucket, _, key = path.partition("/")
        else:
            key = path
        self.name = f"{bucket}/{key}"
        self.op = self._operation(bucket, key, query)
        region = self.server.buckets.get(bucket)
        if region is None:
            raise S3Error(404, "NoSuchBucket", "The specified bucket does not exist", {"BucketName": bucket})
        self._check_region(bucket, region, host_region)
        for name in self.headers:
            low = name.lower()
            if low.startswith("x-amz-") and low not in KNOWN_HEADERS and not low.startswith("x-amz-meta-"):
                if not CHECKSUM_HEADER.match(low):
                    raise unknown(f"the header {name}")
        getattr(self, "_" + self.op)(bucket, key, query, body)

    def _operation(self, bucket, key, query):
        """The S3 operation a request is; an unknown parameter is refused."""
        params = set(query)
        method = self.command
        if not bucket:
            raise unknown("a request without a bucket")
        copy = "x-amz-copy-source" in self.headers
        if not key:
            if method == "HEAD" and not params:
                return "HeadBucket"
            if method == "GET" and query.get("list-type") == "2" and params <= LIST_PARAMS:
                return "ListObjectsV2"
        elif params == {"tagging"} and method in ("GET", "PUT", "DELETE"):
            return {"GET": "Get", "PUT": "Put", "DELETE": "Delete"}[method] + "ObjectTagging"
        elif params == {"acl"} and method in ("GET", "PUT"):
            return {"GET": "Get", "PUT": "Put"}[method] + "ObjectAcl"
        elif params == {"uploads"} and method == "POST":
            return "CreateMultipartUpload"
        elif params == {"uploadId"} and method in ("POST", "DELETE"):
            return {"POST": "CompleteMultipartUpload", "DELETE": "AbortMultipartUpload"}[method]
        elif params == {"uploadId", "partNumber"} and method == "PUT":
            return "UploadPartCopy" if copy else "UploadPart"
        elif not params and method in ("GET", "HEAD", "DELETE"):
            return {"GET": "GetObject", "HEAD": "HeadObject", "DELETE": "DeleteObject"}[method]
        elif not params and method == "PUT":
            return "CopyObject" if copy else "PutObject"
        raise unknown(f"{method} {'an object' if key else 'a bucket'} with the parameters {sorted(params)}")

    def _check_region(self, bucket, region, host_region):
        """Region first, as S3 does, then who asks."""
        auth = self.headers.get("Authorization")
        tell = {"x-amz-bucket-region": region} if self.op == "HeadBucket" else {}
        if host_region and host_region != region:
            raise S3Error(
                301,
                "PermanentRedirect",
                "The bucket you are attempting to access must be addressed using the specified endpoint. "
                "Please send all future requests to this endpoint.",
                {"Endpoint": f"{bucket}.s3.{region}.amazonaws.com", "Bucket": bucket},
                {"x-amz-bucket-region": region},
            )
        if auth is None:
            return
        m = re.match(r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request,", auth)
        if not m:
            raise S3Error(400, "InvalidRequest", "Please use AWS4-HMAC-SHA256.")
        key_id, _, signed_region, service = m.groups()
        self.who = "publisher" if key_id == ACCESS_KEY else "stranger"
        if signed_region != region:
            raise S3Error(
                400,
                "AuthorizationHeaderMalformed",
                f"The authorization header is malformed; the region '{signed_region}' is wrong; expecting '{region}'",
                {"Region": region},
                tell,
            )
        if service != "s3":
            raise S3Error(400, "AuthorizationHeaderMalformed", f"incorrect service {service!r}")
        if key_id != ACCESS_KEY:
            raise S3Error(
                403, "InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records."
            )

    def _need(self, action, bucket, key=""):
        """Refuses a signed request without the right, and every unsigned one."""
        resource = f"arn:aws:s3:::{bucket}" + (f"/{key}" if key else "")
        if self.who == "anonymous":
            raise S3Error(403, "AccessDenied", "Access Denied")
        if action not in RIGHTS:
            raise S3Error(
                403,
                "AccessDenied",
                f'User: {USER_ARN} is not authorized to perform: {action} on resource: "{resource}" '
                f"because no identity-based policy allows the {action} action",
            )

    # --- reads -------------------------------------------------------------

    def _HeadBucket(self, bucket, _key, _query, _body):
        self._need("s3:ListBucket", bucket)
        self._done(200, {"x-amz-bucket-region": self.server.buckets[bucket]})

    def _read_object(self, bucket, key):
        obj = self.server.store.get(bucket, key)
        if self.who == "anonymous":
            # Without the right to list, S3 does not say that a key is missing.
            if obj is None or obj["acl"] != "public-read":
                raise S3Error(403, "AccessDenied", "Access Denied")
            return obj
        self._need("s3:GetObject", bucket, key)
        if obj is None:
            if "s3:ListBucket" not in RIGHTS:
                raise S3Error(403, "AccessDenied", "Access Denied")
            raise S3Error(404, "NoSuchKey", "The specified key does not exist.", {"Key": key})
        return obj

    def _GetObject(self, bucket, key, _query, _body):
        with self.server.store.lock:
            obj = self._read_object(bucket, key)
            etag = f'"{obj["etag"]}"'
            want = self.headers.get("If-Match")
            if want and want.strip('"') != obj["etag"]:
                raise S3Error(412, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold")
            with open(obj["path"], "rb") as f:
                data = f.read()
        headers = {
            "ETag": etag,
            "Last-Modified": formatdate(obj["mtime"], usegmt=True),
            "Accept-Ranges": "bytes",
            "Content-Type": obj["type"],
        }
        headers.update({f"x-amz-meta-{k}": v for k, v in obj["user"].items()})
        if (self.headers.get("If-None-Match") or "").strip('"') == obj["etag"]:
            self._done(304, headers)
            return
        status, rng = 200, self.headers.get("Range")
        if rng:
            m = re.fullmatch(r"bytes=(\d+)-(\d*)", rng)
            if not m:
                raise unknown(f"the range {rng!r}")
            first = int(m.group(1))
            last = min(int(m.group(2) or obj["size"] - 1), obj["size"] - 1)
            if first >= obj["size"]:
                raise S3Error(416, "InvalidRange", "The requested range is not satisfiable")
            status, data = 206, data[first : last + 1]
            headers["Content-Range"] = f"bytes {first}-{last}/{obj['size']}"
        self._done(status, headers, data, len(data))

    _HeadObject = _GetObject

    def _ListObjectsV2(self, bucket, _key, query, _body):
        self._need("s3:ListBucket", bucket)
        prefix, delimiter = query.get("prefix", ""), query.get("delimiter", "")
        after = query.get("start-after", "")
        if "continuation-token" in query:
            after = base64.b64decode(query["continuation-token"]).decode()
        limit = min(int(query.get("max-keys", "1000")), 1000)
        code = (lambda s: urllib.parse.quote(s, safe="/")) if query.get("encoding-type") == "url" else escape
        contents, prefixes, count, cut, last = "", [], 0, False, ""
        with self.server.store.lock:
            for key in self.server.store.keys(bucket):
                if not key.startswith(prefix) or key <= after:
                    continue
                group = None
                if delimiter and delimiter in key[len(prefix) :]:
                    group = prefix + key[len(prefix) :].split(delimiter, 1)[0] + delimiter
                    if group in prefixes or after.startswith(group):
                        last = key
                        continue
                if count == limit:
                    cut = True
                    break
                count, last = count + 1, key
                if group:
                    prefixes.append(group)
                    continue
                obj = self.server.store.get(bucket, key)
                stamp = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(obj["mtime"]))
                contents += (
                    f"<Contents><Key>{code(key)}</Key><LastModified>{stamp}</LastModified>"
                    f"<ETag>&quot;{obj['etag']}&quot;</ETag><Size>{obj['size']}</Size>"
                    "<StorageClass>STANDARD</StorageClass></Contents>"
                )
        inner = f"<Name>{bucket}</Name><Prefix>{code(prefix)}</Prefix><KeyCount>{count}</KeyCount>"
        inner += f"<MaxKeys>{limit}</MaxKeys><IsTruncated>{'true' if cut else 'false'}</IsTruncated>"
        if delimiter:
            inner += f"<Delimiter>{code(delimiter)}</Delimiter>"
        if "encoding-type" in query:
            inner += "<EncodingType>url</EncodingType>"
        if cut:
            inner += f"<NextContinuationToken>{base64.b64encode(last.encode()).decode()}</NextContinuationToken>"
        inner += contents + "".join(f"<CommonPrefixes><Prefix>{code(p)}</Prefix></CommonPrefixes>" for p in prefixes)
        self._xml(200, "ListBucketResult", inner)

    # Refused by RIGHTS; what they would answer is not modelled.
    def _refused(self, bucket, key, _query, _body):
        action = {"GetObjectAcl": "s3:GetObjectAcl", "PutObjectAcl": "s3:PutObjectAcl"}.get(self.op, f"s3:{self.op}")
        self._need(action, bucket, key)
        raise unknown(self.op)

    _GetObjectTagging = _PutObjectTagging = _DeleteObjectTagging = _refused
    _GetObjectAcl = _PutObjectAcl = _refused

    # --- writes ------------------------------------------------------------

    def _write_rights(self, bucket, key):
        """The canned ACL of a write, once the account may write it."""
        self._need("s3:PutObject", bucket, key)
        acl = self.headers.get("x-amz-acl")
        if acl is None:
            return "private"
        self._need("s3:PutObjectAcl", bucket, key)
        if acl not in ACLS:
            raise unknown(f"the canned ACL {acl!r}")
        return acl

    def _conditions(self, bucket, key):
        """If-None-Match: * and If-Match, on the key as it is now (lock held)."""
        current = self.server.store.get(bucket, key)
        none_match, match = self.headers.get("If-None-Match"), self.headers.get("If-Match")
        if none_match is not None:
            if none_match.strip() != "*":
                raise unknown(f"If-None-Match: {none_match} on a write (S3 takes * only)")
            if current:
                raise S3Error(412, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold")
        if match is not None:
            if current is None:
                raise S3Error(404, "NoSuchKey", "The specified key does not exist.", {"Key": key})
            if match.strip('"') != current["etag"]:
                raise S3Error(412, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold")

    def _user_meta(self):
        return {h.lower()[11:]: v for h, v in self.headers.items() if h.lower().startswith("x-amz-meta-")}

    def _PutObject(self, bucket, key, _query, body):
        acl = self._write_rights(bucket, key)
        with self.server.store.lock:
            self._conditions(bucket, key)
            etag = self.server.store.put(bucket, key, body, acl, self.headers.get("Content-Type"), self._user_meta())
        self.note = f"acl={acl}"
        self._done(200, {"ETag": f'"{etag}"'})

    def _DeleteObject(self, bucket, key, _query, _body):
        self._need("s3:DeleteObject", bucket, key)
        with self.server.store.lock:
            self.server.store.delete(bucket, key)
        self._done(204)

    def _copy_source(self):
        """The source object of a copy, read with the account's rights."""
        source = urllib.parse.unquote(self.headers["x-amz-copy-source"]).lstrip("/")
        bucket, _, key = source.partition("/")
        if "?" in key:
            raise unknown("a copy of an object's version")
        if bucket not in self.server.buckets:
            raise S3Error(404, "NoSuchBucket", "The specified bucket does not exist", {"BucketName": bucket})
        obj = self._read_object(bucket, key)
        want = self.headers.get("x-amz-copy-source-if-match")
        if want is not None and want.strip('"') != obj["etag"]:
            raise S3Error(412, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold")
        with open(obj["path"], "rb") as f:
            return obj, f.read()

    def _CopyObject(self, bucket, key, _query, _body):
        acl = self._write_rights(bucket, key)
        directive = self.headers.get("x-amz-metadata-directive", "COPY")
        if directive not in ("COPY", "REPLACE"):
            raise S3Error(400, "InvalidArgument", "Unknown metadata directive.")
        with self.server.store.lock:
            obj, data = self._copy_source()
            self._conditions(bucket, key)
            keep = directive == "COPY"
            ctype = obj["type"] if keep else self.headers.get("Content-Type")
            # The ACL is never copied: without x-amz-acl the copy is private.
            etag = self.server.store.put(bucket, key, data, acl, ctype, obj["user"] if keep else self._user_meta())
        self.note = f"acl={acl} from={urllib.parse.unquote(self.headers['x-amz-copy-source']).lstrip('/')}"
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
        self._xml(200, "CopyObjectResult", f"<LastModified>{stamp}</LastModified><ETag>&quot;{etag}&quot;</ETag>")

    def _CreateMultipartUpload(self, bucket, key, _query, _body):
        acl = self._write_rights(bucket, key)
        store = self.server.store
        with store.lock:
            store.upload_count += 1
            upload = f"stand-in-upload-{store.upload_count}"
            store.uploads[upload] = {
                "bucket": bucket,
                "key": key,
                "acl": acl,
                "type": self.headers.get("Content-Type"),
                "user": self._user_meta(),
                "parts": {},
            }
        self.note = f"acl={acl}"
        self._xml(
            200,
            "InitiateMultipartUploadResult",
            f"<Bucket>{bucket}</Bucket><Key>{escape(key)}</Key><UploadId>{upload}</UploadId>",
        )

    def _upload(self, bucket, key, query):
        self._need("s3:PutObject", bucket, key)
        upload = self.server.store.uploads.get(query["uploadId"])
        if not upload or (upload["bucket"], upload["key"]) != (bucket, key):
            raise S3Error(404, "NoSuchUpload", "The specified upload does not exist.")
        return upload

    def _UploadPart(self, bucket, key, query, body):
        with self.server.store.lock:
            upload = self._upload(bucket, key, query)
            upload["parts"][int(query["partNumber"])] = body
        self._done(200, {"ETag": f'"{hashlib.md5(body).hexdigest()}"'})

    def _UploadPartCopy(self, bucket, key, query, _body):
        with self.server.store.lock:
            upload = self._upload(bucket, key, query)
            _, data = self._copy_source()
            rng = self.headers.get("x-amz-copy-source-range")
            if rng:
                m = re.fullmatch(r"bytes=(\d+)-(\d+)", rng)
                if not m or int(m.group(2)) >= len(data):
                    raise S3Error(400, "InvalidArgument", "The x-amz-copy-source-range value is not valid")
                data = data[int(m.group(1)) : int(m.group(2)) + 1]
            upload["parts"][int(query["partNumber"])] = data
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
        etag = hashlib.md5(data).hexdigest()
        self._xml(200, "CopyPartResult", f"<LastModified>{stamp}</LastModified><ETag>&quot;{etag}&quot;</ETag>")

    def _CompleteMultipartUpload(self, bucket, key, query, body):
        store = self.server.store
        with store.lock:
            upload = self._upload(bucket, key, query)
            text = body.decode()
            listed = [
                (int(re.search(r"<PartNumber>(\d+)</PartNumber>", p).group(1)),
                 re.search(r"<ETag>(?:&quot;|\"|&#34;)?([0-9a-f]+)", p).group(1))
                for p in re.findall(r"<Part>.*?</Part>", text, re.S)
            ]
            if not listed or listed != sorted(listed):
                raise S3Error(400, "InvalidPartOrder", "The list of parts was not in ascending order.")
            parts = []
            for number, etag in listed:
                part = upload["parts"].get(number)
                if part is None or hashlib.md5(part).hexdigest() != etag:
                    raise S3Error(400, "InvalidPart", "One or more of the specified parts could not be found.")
                parts.append(part)
            if any(len(p) < MIN_PART for p in parts[:-1]):
                raise S3Error(400, "EntityTooSmall", "Your proposed upload is smaller than the minimum allowed size")
            self._conditions(bucket, key)
            md5s = b"".join(hashlib.md5(p).digest() for p in parts)
            etag = f"{hashlib.md5(md5s).hexdigest()}-{len(parts)}"
            store.put(bucket, key, b"".join(parts), upload["acl"], upload["type"], upload["user"], etag)
            del store.uploads[query["uploadId"]]
        self.note = f"acl={upload['acl']} parts={len(parts)}"
        self._xml(
            200,
            "CompleteMultipartUploadResult",
            f"<Location>https://{bucket}.s3.amazonaws.com/{escape(key)}</Location><Bucket>{bucket}</Bucket>"
            f"<Key>{escape(key)}</Key><ETag>&quot;{etag}&quot;</ETag>",
        )

    def _AbortMultipartUpload(self, bucket, key, query, _body):
        with self.server.store.lock:
            self._upload(bucket, key, query)
            del self.server.store.uploads[query["uploadId"]]
        self._done(204)


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, root, buckets):
        self.store = Store(root)
        self.buckets = buckets
        self.log_path = os.path.join(root, "requests.log")
        open(self.log_path, "a", encoding="utf-8").close()
        self.log_lock = threading.Lock()
        self.ca, self.tls = certificates(os.path.join(root, "tls"), buckets)
        super().__init__(("127.0.0.1", 0), Handler)
        self.port = self.server_address[1]
        # curl -I prints the proxy's answer too, first: a script that reads the
        # status line would read the proxy's 200.
        self.curl_home = os.path.join(root, "curl")
        os.makedirs(self.curl_home, exist_ok=True)
        with open(os.path.join(self.curl_home, ".curlrc"), "w", encoding="utf-8") as f:
            f.write("suppress-connect-headers\n")

    def handle_error(self, request, client_address):
        # A client that hung up is not news; anything else is a bug here.
        error = sys.exc_info()[1]
        if not isinstance(error, (ConnectionError, ssl.SSLError, TimeoutError)):
            super().handle_error(request, client_address)

    def record(self, who, op, name, status, note=""):
        with self.log_lock, open(self.log_path, "a", encoding="utf-8") as f:
            f.write(f"{who} {op} {name} {status}{' ' + note if note else ''}\n")

    def parse_host(self, host):
        """(bucket or None, region or None for the global endpoint), or None."""
        m = re.fullmatch(r"(?:([a-z0-9.-]+)\.)?s3(?:\.([a-z0-9-]+))?\.amazonaws\.com", host)
        if not m or (m.group(2) and m.group(2) not in REGIONS):
            return None
        return m.group(1), m.group(2)

    def environment(self):
        proxy = f"http://127.0.0.1:{self.port}"
        env = dict.fromkeys(("http_proxy", "https_proxy", "HTTPS_PROXY", "HTTP_PROXY"), proxy)
        env.update(
            {
                "no_proxy": "",
                "NO_PROXY": "",
                "AWS_CA_BUNDLE": self.ca,
                "CURL_CA_BUNDLE": self.ca,
                "AWS_ACCESS_KEY_ID": ACCESS_KEY,
                "AWS_SECRET_ACCESS_KEY": SECRET_KEY,
                "AWS_CONFIG_FILE": os.devnull,
                "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
                "AWS_EC2_METADATA_DISABLED": "true",
                "AWS_PAGER": "",
                "CURL_HOME": self.curl_home,
                "S3_STAND_IN_PORT": str(self.port),
            }
        )
        return env


# What an operator's shell may hold that would lead a client elsewhere, or
# hide that a script names no region.
UNSET = (
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_SESSION_TOKEN",
    "AWS_ENDPOINT_URL",
    "AWS_ENDPOINT_URL_S3",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "ALL_PROXY",
    "all_proxy",
)


def certificates(folder, buckets):
    """A throwaway authority and a certificate for the S3 hosts: (CA file, context)."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    names = ["s3.amazonaws.com", "*.s3.amazonaws.com"]
    for region in REGIONS:
        names += [f"s3.{region}.amazonaws.com", f"*.s3.{region}.amazonaws.com"]
    config = os.path.join(folder, "openssl.cnf")
    with open(config, "w", encoding="utf-8") as f:
        f.write(
            "[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = S3 stand-in for tests\n"
            "[ca]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign\n"
            "subjectKeyIdentifier = hash\n"
            "[leaf]\nbasicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\n"
            "extendedKeyUsage = serverAuth\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n"
            "subjectAltName = " + ", ".join(f"DNS:{n}" for n in names) + "\n"
        )

    def openssl(*args):
        done = subprocess.run(["openssl", *args], cwd=folder, capture_output=True, text=True)
        if done.returncode:
            sys.exit(f"s3_stand_in: openssl {args[0]} failed: {done.stderr.strip()}")

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2", "-config", "openssl.cnf",
            "-extensions", "ca", "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-config", "openssl.cnf",
            "-subj", "/CN=s3.amazonaws.com", "-keyout", "leaf.key", "-out", "leaf.csr")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", "2", "-sha256",
            "-days", "2", "-extfile", "openssl.cnf", "-extensions", "leaf", "-out", "leaf.pem")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(os.path.join(folder, "leaf.pem"), os.path.join(folder, "leaf.key"))
    return os.path.join(folder, "ca.pem"), context


def main(argv):
    parser = argparse.ArgumentParser(description="A local S3 that behaves like the real one (see the file's header).")
    sub = parser.add_subparsers(dest="mode", required=True)
    for mode in ("serve", "run"):
        p = sub.add_parser(mode)
        p.add_argument("--dir", required=True)
        p.add_argument("--bucket", action="append", default=[], metavar="NAME[=REGION]")
        if mode == "serve":
            p.add_argument("--env-file", required=True)
        else:
            p.add_argument("command", nargs="+")
    args = parser.parse_args(argv)
    buckets = dict(DEFAULT_BUCKETS)
    for spec in args.bucket:
        name, _, region = spec.partition("=")
        region = region or "eu-west-1"
        if region not in REGIONS:
            parser.error(f"unknown region {region}")
        buckets[name] = region
    root = os.path.abspath(args.dir)
    os.makedirs(root, exist_ok=True)
    server = Server(root, buckets)
    if args.mode == "run":
        threading.Thread(target=server.serve_forever, daemon=True).start()
        env = {k: v for k, v in os.environ.items() if k not in UNSET}
        env.update(server.environment())
        # A region given on this command's own line is the caller's choice.
        env.update({k: os.environ[k] for k in ("AWS_REGION", "AWS_DEFAULT_REGION") if k in os.environ})
        status = subprocess.run(args.command, env=env).returncode
        server.shutdown()
        return status if status >= 0 else 128 - status
    lines = [f"unset {name}\n" for name in UNSET]
    lines += [f"export {k}={shlex.quote(v)}\n" for k, v in server.environment().items()]
    tmp = args.env_file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.writelines(lines)
    # The socket listens since Server(): a client that connects now is served.
    os.replace(tmp, args.env_file)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

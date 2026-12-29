"""Unit tests of ci/s3_stand_in.py: what a real S3 answers, and refuses.

  python3 -m unittest discover -s ci -p 'test_*.py'

Plain HTTP requests, so that these run without aws or deb-s3; the rehearsals of
the publishing scripts (tools/release_tests or tests/release) run the real
clients. Needs the openssl command.
"""

import base64
import hashlib
import http.client
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s3_stand_in as s3  # noqa: E402

HOME = "edamame.s3.eu-west-1.amazonaws.com"
GLOBAL = "edamame.s3.amazonaws.com"


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
class StandIn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="s3-stand-in-")
        cls.server = s3.Server(cls.dir, {"edamame": "eu-west-1", "elsewhere": "us-west-2"})
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.tls = ssl.create_default_context(cafile=cls.server.ca)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.dir)

    def ask(self, method, path, body=b"", headers=None, host=HOME, region="eu-west-1", key=s3.ACCESS_KEY):
        """(status, headers, body); region None sends an unsigned request."""
        sent = dict(headers or {})
        if region:
            sent["Authorization"] = (
                f"AWS4-HMAC-SHA256 Credential={key}/20260101/{region}/s3/aws4_request, "
                "SignedHeaders=host, Signature=0"
            )
        c = http.client.HTTPSConnection("127.0.0.1", self.server.port, context=self.tls, timeout=20)
        c.set_tunnel(host, 443)
        try:
            c.request(method, path, body or None, sent)
            r = c.getresponse()
            return r.status, r.headers, r.read()
        finally:
            c.close()

    def put(self, key, body=b"data", **headers):
        sent = {k.replace("_", "-"): v for k, v in headers.items()}
        status, answer, text = self.ask("PUT", f"/{key}", body, sent)
        self.assertEqual(status, 200, text)
        return answer["ETag"]

    def refused(self, answer, status, code):
        self.assertEqual(answer[0], status, answer[2])
        self.assertIn(f"<Code>{code}</Code>".encode(), answer[2])

    def test_a_host_that_is_not_s3_is_never_reached(self):
        for host in ("example.com", "api.github.com", "edamame.s3.mars-1.amazonaws.com"):
            with self.assertRaisesRegex(OSError, "403"):
                self.ask("GET", "/", host=host)

    def test_the_region_of_the_signature(self):
        self.put("region/a", x_amz_acl="public-read")
        # The global host with the default region of a client that was given none.
        answer = self.ask("GET", "/region/a", host=GLOBAL, region="us-east-1")
        self.refused(answer, 400, "AuthorizationHeaderMalformed")
        self.assertIn(b"<Region>eu-west-1</Region>", answer[2])
        # The same as a HEAD: no body, no header, nothing to learn the region from.
        status, headers, body = self.ask("HEAD", "/region/a", host=GLOBAL, region="us-east-1")
        self.assertEqual((status, body), (400, b""))
        self.assertNotIn("x-amz-bucket-region", headers)
        self.assertEqual(self.ask("GET", "/region/a", host=GLOBAL)[0], 200)

    def test_the_region_of_the_host(self):
        host = "edamame.s3.us-east-1.amazonaws.com"
        answer = self.ask("GET", "/region/a", host=host, region="us-east-1")
        self.refused(answer, 301, "PermanentRedirect")
        self.assertIn(HOME.encode(), answer[2])
        self.assertEqual(answer[1]["x-amz-bucket-region"], "eu-west-1")
        self.assertEqual(self.ask("HEAD", "/region/a", host=host, region="us-east-1")[::2], (301, b""))
        self.assertEqual(self.ask("GET", "/", host="elsewhere.s3.eu-west-1.amazonaws.com", region=None)[0], 501)
        self.refused(self.ask("GET", "/k", host="elsewhere.s3.eu-west-1.amazonaws.com"), 301, "PermanentRedirect")

    def test_tags_may_not_be_read_or_written(self):
        self.put("tags/a")
        answer = self.ask("GET", "/tags/a?tagging")
        self.refused(answer, 403, "AccessDenied")
        self.assertIn(b"is not authorized to perform: s3:GetObjectTagging", answer[2])
        self.refused(self.ask("PUT", "/tags/a?tagging", b"<Tagging/>"), 403, "AccessDenied")
        self.refused(self.ask("GET", "/tags/a?acl"), 403, "AccessDenied")

    def test_what_anybody_reads(self):
        self.put("open/a", x_amz_acl="public-read")
        self.put("open/b")
        self.assertEqual(self.ask("GET", "/open/a", region=None)[2], b"data")
        self.refused(self.ask("GET", "/open/b", region=None), 403, "AccessDenied")
        # No right to list: a missing key is not told from a private one.
        self.refused(self.ask("GET", "/open/none", region=None), 403, "AccessDenied")
        self.refused(self.ask("GET", "/?list-type=2", region=None), 403, "AccessDenied")
        for method in ("PUT", "DELETE"):
            self.refused(self.ask(method, "/open/a", b"x", region=None), 403, "AccessDenied")
        self.refused(self.ask("GET", "/open/none"), 404, "NoSuchKey")
        self.assertEqual(self.ask("HEAD", "/open/none")[0], 404)
        self.refused(self.ask("GET", "/open/a", key="AKIASOMEBODYELSE0000"), 403, "InvalidAccessKeyId")

    def test_an_object_a_test_put_there_is_public(self):
        path = os.path.join(self.dir, "objects", "edamame", "seeded", "a")
        os.makedirs(os.path.dirname(path))
        with open(path, "wb") as f:
            f.write(b"seed")
        status, headers, body = self.ask("GET", "/seeded/a", region=None)
        self.assertEqual((status, body), (200, b"seed"))
        self.assertEqual(headers["ETag"], f'"{hashlib.md5(b"seed").hexdigest()}"')

    def test_conditional_writes(self):
        self.assertEqual(self.ask("PUT", "/cond/a", b"1", {"If-None-Match": "*"})[0], 200)
        self.refused(self.ask("PUT", "/cond/a", b"2", {"If-None-Match": "*"}), 412, "PreconditionFailed")
        etag = f'"{hashlib.md5(b"1").hexdigest()}"'
        self.assertEqual(self.ask("PUT", "/cond/a", b"3", {"If-Match": etag})[0], 200)
        self.refused(self.ask("PUT", "/cond/a", b"4", {"If-Match": etag}), 412, "PreconditionFailed")
        self.refused(self.ask("PUT", "/cond/none", b"4", {"If-Match": etag}), 404, "NoSuchKey")
        self.assertEqual(self.ask("GET", "/cond/a")[2], b"3")

    def test_one_of_many_concurrent_creations_wins(self):
        answers = []

        def create(n):
            answers.append(self.ask("PUT", "/cond/race", str(n).encode(), {"If-None-Match": "*"})[0])

        threads = [threading.Thread(target=create, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(answers), [200] + [412] * 7)

    def test_a_copy(self):
        etag = self.put("copy/a", b"source", x_amz_acl="public-read", x_amz_meta_md5="m")
        source = {"x-amz-copy-source": "/edamame/copy/a"}
        self.assertEqual(self.ask("PUT", "/copy/b", headers=source)[0], 200)
        status, headers, body = self.ask("GET", "/copy/b")
        self.assertEqual((status, body, headers["x-amz-meta-md5"]), (200, b"source", "m"))
        # The ACL is not copied.
        self.assertEqual(self.ask("GET", "/copy/b", region=None)[0], 403)
        self.ask("PUT", "/copy/b", headers={**source, "x-amz-acl": "public-read"})
        self.assertEqual(self.ask("GET", "/copy/b", region=None)[0], 200)
        match = {**source, "x-amz-copy-source-if-match": etag.strip('"')}
        self.assertEqual(self.ask("PUT", "/copy/c", headers=match)[0], 200)
        match["x-amz-copy-source-if-match"] = "0" * 32
        self.refused(self.ask("PUT", "/copy/d", headers=match), 412, "PreconditionFailed")
        self.refused(
            self.ask("PUT", "/copy/d", headers={"x-amz-copy-source": "edamame/copy/none"}), 404, "NoSuchKey"
        )

    def multipart(self, key, parts):
        status, _, body = self.ask("POST", f"/{key}?uploads", headers={"x-amz-acl": "public-read"})
        self.assertEqual(status, 200, body)
        upload = body.split(b"<UploadId>")[1].split(b"</UploadId>")[0].decode()
        listed = ""
        for n, part in enumerate(parts, 1):
            status, headers, body = self.ask("PUT", f"/{key}?partNumber={n}&uploadId={upload}", part)
            self.assertEqual(status, 200, body)
            listed += f"<Part><PartNumber>{n}</PartNumber><ETag>{headers['ETag']}</ETag></Part>"
        done = f"<CompleteMultipartUpload>{listed}</CompleteMultipartUpload>".encode()
        return self.ask("POST", f"/{key}?uploadId={upload}", done)

    def test_a_multipart_upload(self):
        big = b"x" * s3.MIN_PART
        self.assertEqual(self.multipart("parts/a", [big, b"end"])[0], 200)
        status, headers, body = self.ask("GET", "/parts/a", region=None)
        self.assertEqual((status, body), (200, big + b"end"))
        md5s = hashlib.md5(big).digest() + hashlib.md5(b"end").digest()
        self.assertEqual(headers["ETag"], f'"{hashlib.md5(md5s).hexdigest()}-2"')
        self.refused(self.multipart("parts/b", [b"small", b"end"]), 400, "EntityTooSmall")
        self.assertEqual(self.ask("HEAD", "/parts/b")[0], 404)
        self.refused(self.ask("POST", "/parts/a?uploadId=none", b"<x/>"), 404, "NoSuchUpload")

    def test_a_listing_and_its_pages(self):
        for name in ("a", "b/1", "b/2", "c d"):
            self.put(f"list/{name}".replace(" ", "%20"))
        body = self.ask("GET", "/?list-type=2&prefix=list/&encoding-type=url")[2].decode()
        self.assertIn("<KeyCount>4</KeyCount>", body)
        self.assertIn("<Key>list/c%20d</Key>", body)
        body = self.ask("GET", "/?list-type=2&prefix=list/&delimiter=/")[2].decode()
        self.assertIn("<CommonPrefixes><Prefix>list/b/</Prefix></CommonPrefixes>", body)
        self.assertNotIn("list/b/1", body)
        seen, token = [], ""
        while True:
            body = self.ask("GET", f"/?list-type=2&prefix=list/&max-keys=1{token}")[2].decode()
            seen.append(body.split("<Key>")[1].split("</Key>")[0])
            if "<IsTruncated>true" not in body:
                break
            token = "&continuation-token=" + body.split("<NextContinuationToken>")[1].split("<")[0].replace("=", "%3D")
        self.assertEqual(seen, ["list/a", "list/b/1", "list/b/2", "list/c d"])

    def test_a_payload_that_is_not_the_one_announced(self):
        wrong = base64.b64encode(hashlib.md5(b"other").digest()).decode()
        self.refused(self.ask("PUT", "/sum/a", b"data", {"Content-MD5": wrong}), 400, "BadDigest")
        self.refused(
            self.ask("PUT", "/sum/a", b"data", {"x-amz-content-sha256": "0" * 64}), 400, "XAmzContentSHA256Mismatch"
        )
        self.refused(self.ask("PUT", "/sum/a", b"data", {"x-amz-checksum-crc32": "AAAAAA=="}), 400, "BadDigest")
        crc = base64.b64encode(zlib.crc32(b"data").to_bytes(4, "big"))
        chunked = b"4\r\ndata\r\n0\r\nx-amz-checksum-crc32:" + crc + b"\r\n\r\n"
        self.assertEqual(
            self.ask("PUT", "/sum/b", chunked, {"x-amz-content-sha256": "STREAMING-UNSIGNED-PAYLOAD-TRAILER"})[0], 200
        )
        self.assertEqual(self.ask("GET", "/sum/b")[2], b"data")

    def test_a_range(self):
        self.put("range/a", b"0123456789")
        status, headers, body = self.ask("GET", "/range/a", headers={"Range": "bytes=2-4"})
        self.assertEqual((status, body, headers["Content-Range"]), (206, b"234", "bytes 2-4/10"))

    def test_what_it_does_not_know_it_refuses(self):
        for method, path, headers in (
            ("PUT", "/new/a", {"x-amz-storage-class": "GLACIER"}),
            ("PUT", "/new/a", {"x-amz-acl": "authenticated-read"}),
            ("PUT", "/new/a", {"If-None-Match": '"etag"'}),
            ("GET", "/new/a?versionId=1", {}),
            ("GET", "/?location", {}),
            ("POST", "/?delete", {}),
            ("GET", "/", {}),
        ):
            self.refused(self.ask(method, path, headers=headers), 501, "NotImplemented")
        self.assertFalse(os.path.exists(os.path.join(self.dir, "objects", "edamame", "new")))
        self.refused(self.ask("GET", "/a", host="other.s3.eu-west-1.amazonaws.com"), 404, "NoSuchBucket")

    def test_a_command_run_with_the_server(self):
        script = (
            "import os, urllib.parse as u; "
            "assert 'AWS_PROFILE' not in os.environ; "
            "assert os.environ['AWS_REGION'] == 'eu-west-3'; "
            "assert u.urlsplit(os.environ['https_proxy']).hostname == '127.0.0.1'; "
            "raise SystemExit(7)"
        )
        done = subprocess.run(
            [sys.executable, s3.__file__, "run", "--dir", os.path.join(self.dir, "run"), "--", sys.executable, "-c", script],
            env={**os.environ, "AWS_PROFILE": "operator", "AWS_REGION": "eu-west-3"},
        )
        self.assertEqual(done.returncode, 7)


if __name__ == "__main__":
    unittest.main()

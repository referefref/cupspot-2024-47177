"""Tests for CUPSpot. Run on Linux with: python3 -m unittest discover tests   (no CUPS needed)"""
import json
import logging
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

WORK = tempfile.mkdtemp()
os.chdir(WORK)                                     # honeypot_exploit.log is written to the working directory
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import cupspot                                     # noqa: E402
from cupspot import CHARSET, KEYWORD, LANGUAGE, MIME, NAME, URI, attr, encode_attribute, parse_ipp  # noqa: E402

QUEUE = {"name": "Finance_LaserJet", "info": "HP LaserJet", "location": "Finance", "device": "usb://HP/LaserJet?serial=VNB1",
         "ppd": "x", "configured": 1700000000, "last_job": 1700000100, "next_job": 41}


def ipp(op, *attrs, document=b"", version=0x0200, request_id=7):
    head = [attr("attributes-charset", CHARSET, "utf-8"), attr("attributes-natural-language", LANGUAGE, "en")]
    return struct.pack(">HHI", version, op, request_id) + b"\x01" + b"".join(
        encode_attribute(*a) for a in head + list(attrs)) + b"\x03" + document


def printer_uri(name="Finance_LaserJet"):
    return attr("printer-uri", URI, "ipp://127.0.0.1/printers/" + name)


class Exploit(unittest.TestCase):
    MARK = 'https://example.invalid/"\n*FoomaticRIPCommandLine: "echo TEST'

    def alerts(self, body):
        with self.assertLogs(level="INFO") as logs:
            logging.info("start")
            found = cupspot.detect_exploit(body, "192.0.2.1")
        return found, logs.output[1:]

    def test_policy_uri_raises_alert(self):
        found, lines = self.alerts(ipp(0x0b, attr("printer-privacy-policy-uri", URI, self.MARK)))
        self.assertTrue(found)
        self.assertIn("Exploit attempt detected: b'https://example.invalid/", lines[0])
        self.assertIn("192.0.2.1", lines[0])

    def test_other_attribute_and_filter_line(self):
        self.assertTrue(self.alerts(ipp(0x0b, attr("printer-info", NAME, 'x"\n*cupsFilter2: "a b 0 c"')))[0])

    def test_not_ipp(self):
        self.assertTrue(self.alerts(b"printer-privacy-policy-uri=FoomaticRIPCommandLine")[0])

    def test_harmless(self):
        for body in (b"", b"printer-privacy-policy-uri=1", ipp(0x0b, attr("printer-privacy-policy-uri", URI, "https://x/")),
                     ipp(0x02, printer_uri(), document=b"a page about FoomaticRIPCommandLine")):
            self.assertEqual(self.alerts(body), (False, []))


class Queue(unittest.TestCase):
    PPDS = ["drv:///sample.drv/laserjet.ppd HP LaserJet", "drv:///sample.drv/zebra.ppd Zebra", "drv:///sample.drv/generic.ppd G"]

    def test_names_and_devices_fit(self):
        for _ in range(300):
            q = cupspot.generate_queue(self.PPDS)
            self.assertRegex(q["name"], r"^[A-Za-z0-9_-]{4,60}$")
            self.assertNotRegex(q["name"], r"^Printer_")
            self.assertRegex(q["device"], r"^usb://\S+\?serial=[A-Z0-9]+$")
            if q["info"].startswith("Zebra"):
                self.assertIn("zebra", q["ppd"])

    def test_restart_keeps_queue_and_removes_old_ones(self):
        path = os.path.join(WORK, "queue.json")
        printers = {"Printer_ABCD1234": {"device-uri": "file:/dev/null"}, "Printer_ZZZZ1234": {"device-uri": "usb://HP/x"}}
        conn = mock.Mock()
        conn.getPrinters.side_effect = lambda: dict(printers)
        conn.deletePrinter.side_effect = printers.pop
        conn.addPrinter.side_effect = lambda name, **kw: printers.update({name: {"device-uri": kw["device"]}})
        cups = mock.Mock(Connection=lambda: conn, IPPError=RuntimeError)
        with mock.patch.dict(sys.modules, cups=cups), mock.patch.object(cupspot, "get_available_ppds", return_value=self.PPDS):
            state = cupspot.State(path)
            self.assertTrue(cupspot.run_cups_fake_printer(state))
            name = state.queue["name"]
            again = cupspot.State(path)
            self.assertTrue(cupspot.run_cups_fake_printer(again))
            self.assertEqual(again.queue["name"], name)
            self.assertEqual(set(printers), {name, "Printer_ZZZZ1234"})
            self.assertTrue(cupspot.run_cups_fake_printer(cupspot.State(path), new_queue=True))
            self.assertEqual(len(printers), 2)


class Listener(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(WORK, "q.json"), "w") as fh:
            json.dump(QUEUE, fh)
        with mock.patch.object(cupspot.PrintServer, "snapshot"):
            cls.printer = cupspot.PrintServer(cupspot.State(os.path.join(WORK, "q.json")))
        cls.printer.attributes = [attr("printer-name", NAME, QUEUE["name"]), attr("printer-state", cupspot.ENUM, 3),
                                  attr("printer-uri-supported", URI, "ipp://localhost/printers/Finance_LaserJet"),
                                  attr("document-format-supported", MIME, "text/plain", "application/pdf")]
        cls.printer.groups = {"all": {a[0] for a in cls.printer.attributes}}
        cls.server = cupspot.Listener(("127.0.0.1", 0), cupspot.PrinterRequestHandler, cls.printer)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def raw(self, data, wait=3):
        with socket.create_connection(("127.0.0.1", self.port), timeout=wait) as s:
            s.sendall(data)
            out = b""
            try:
                while True:
                    part = s.recv(65536)
                    if not part:
                        break
                    out += part
            except socket.timeout:
                pass
            return out

    def post(self, body, kind="application/ipp"):
        out = self.raw(b"POST / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                       % (self.port, kind.encode(), len(body)) + body)
        head, _, body = out.partition(b"\r\n\r\n")
        return head.decode(), body

    def ask(self, *args, **kw):
        head, body = self.post(ipp(*args, **kw))
        self.assertTrue(head.startswith("HTTP/1.1 200 OK"), head)
        version, status, request_id, groups, _ = parse_ipp(body)
        self.assertEqual(request_id, kw.get("request_id", 7))
        return status, {name: values[0][1] for _, attrs in groups for name, values in attrs}

    def test_printer_attributes(self):
        status, attrs = self.ask(0x0b, printer_uri())
        self.assertEqual(status, 0)
        self.assertEqual(attrs["printer-name"], b"Finance_LaserJet")
        self.assertEqual(attrs["printer-uri-supported"], b"ipp://127.0.0.1:%d/printers/Finance_LaserJet" % self.port)
        status, attrs = self.ask(0x0b, printer_uri(), attr("requested-attributes", KEYWORD, "printer-state"))
        self.assertNotIn("printer-name", attrs)
        self.assertEqual(self.ask(0x0b, printer_uri("other"))[0], 0x0406)

    def test_print_job(self):
        user = attr("requesting-user-name", NAME, "bob")
        status, attrs = self.ask(0x02, printer_uri(), user, attr("job-name", NAME, "invoice"), document=b"hello")
        self.assertEqual(status, 0)
        job, = struct.unpack(">i", attrs["job-id"])
        number = ["job-id", [(cupspot.INT, struct.pack(">i", job))]]
        self.assertEqual(self.ask(0x09, printer_uri(), number, user)[1]["job-name"], b"invoice")
        self.assertNotIn("job-name", self.ask(0x09, printer_uri(), number)[1])
        self.assertEqual(self.ask(0x08, printer_uri(), number, user)[0], 0)
        self.assertEqual(self.ask(0x08, printer_uri(), number, user)[0], 0x0404)
        self.assertEqual(self.ask(0x02, printer_uri())[0], 0x0400)
        self.assertEqual(self.ask(0x02, printer_uri(), attr("document-format", MIME, "a/b"), document=b"x")[0], 0x040a)

    def test_versions_and_admin(self):
        self.assertEqual(self.ask(0x0b, printer_uri(), version=0x0900)[0], 0x0503)
        head, _ = self.post(ipp(0x4003, printer_uri("new")))
        self.assertTrue(head.startswith("HTTP/1.1 426 "), head)

    def test_http(self):
        get = b"%s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        self.assertIn(b"Web Interface is Disabled", self.raw(get % b"GET /printers/"))
        self.assertTrue(self.raw(get % b"GET /nope").startswith(b"HTTP/1.1 404 Not Found\r\n"))
        self.assertTrue(self.raw(get % b"GET /../../etc/passwd").startswith(b"HTTP/1.1 403 Forbidden\r\n"))
        self.assertTrue(self.raw(get % b"OPTIONS *").startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertEqual(self.raw(b"hello\r\n\r\n"), b"")
        self.assertTrue(self.raw(b"GET / HTTP/1.1\r\n\r\n").startswith(b"HTTP/1.1 400 Bad Request\r\n"))
        self.assertIn("text/html", self.post(b"printer-privacy-policy-uri=1", "text/plain")[0])

    def test_keep_alive_and_chunked(self):
        body = ipp(0x0b, printer_uri())
        out = self.raw(b"OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nPOST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/ipp\r\n"
                       b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(body), body))
        self.assertEqual(out.count(b"HTTP/1.1 200 OK"), 2)
        self.assertIn(b"Finance_LaserJet", out)

    def test_bad_lengths(self):
        for header in (b"", b"Content-Length: abc\r\n", b"Content-Length: 0\r\n"):
            with mock.patch.object(cupspot, "BODY_TIMEOUT", 0.3):
                out = self.raw(b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/ipp\r\n" + header + b"\r\n", 2)
            self.assertTrue(out.startswith(b"HTTP/1.1 400 Bad Request\r\n"), out)
        with mock.patch.object(cupspot, "MAX_BODY", 100):
            self.assertTrue(self.post(b"x" * 5000, "text/plain")[0].startswith("HTTP/1.1 413 "))

    def test_idle_clients_do_not_block_and_are_limited(self):
        idle = [socket.create_connection(("127.0.0.1", self.port)) for _ in range(cupspot.MAX_PER_HOST - 2)]
        try:
            started = time.time()
            self.assertEqual(self.ask(0x0b, printer_uri())[0], 0)
            self.assertLess(time.time() - started, 1)
            extra = [socket.create_connection(("127.0.0.1", self.port), timeout=2) for _ in range(5)]
            time.sleep(0.3)
            closed = 0
            for s in extra:
                s.settimeout(0.3)
                try:
                    closed += s.recv(1) == b""
                except socket.timeout:
                    pass
                except ConnectionError:
                    closed += 1
                s.close()
            self.assertGreaterEqual(closed, 3)
        finally:
            for s in idle:
                s.close()

    def test_job_memory_is_bounded(self):
        with mock.patch.object(cupspot, "MAX_JOBS", 3):
            results = [self.printer.add_job("a", "b", "text/plain", None, 10 ** 9, "h") for _ in range(20)]
        self.assertIsNone(results[-1])
        self.printer.jobs.clear()
        self.printer.busy_until = 0


if __name__ == "__main__":
    unittest.main()

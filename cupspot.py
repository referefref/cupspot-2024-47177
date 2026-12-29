#!/usr/bin/python3
"""CUPSpot: a CUPS print server honeypot (CVE-2024-47177).

Adds a decoy queue to the local CUPS scheduler, then answers HTTP and IPP requests on its own
listener the way a CUPS server with that queue does (web interface switched off), records every
request and looks for command injection in the attributes. Nothing a client sends is printed,
passed on to CUPS or run.
"""

import argparse
import http.client
import json
import logging
import logging.handlers
import os
import random
import re
import socket
import string
import struct
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from email.utils import formatdate
from socketserver import StreamRequestHandler, ThreadingTCPServer
from urllib.parse import unquote, urlsplit

__version__ = "1.1.0"


def say(message, file=None, flush=True):
    """Console output in one write, so that lines from parallel requests never run together."""
    file = file or sys.stdout
    file.write(f"{message}\n")
    if flush:
        file.flush()

SERVER_PORT = 12345                        # default listener port
CUPS_SOCKET = "/run/cups/cups.sock"
DOC_ROOTS = ("/usr/share/cups/doc-root", "/usr/share/doc/cups", "/usr/share/cups/www")

MAX_CLIENTS = 100                          # connections served at once (the CUPS default)
MAX_PER_HOST = 20                          # of which from one address
MAX_BODY = 64 * 1024 * 1024                # larger requests are refused
KEEP_BODY = 1024 * 1024                    # part of a body that is kept in memory and inspected
MAX_JOBS = 500                             # jobs remembered (the CUPS default)
IDLE_TIMEOUT = 60                          # seconds without a request
BODY_TIMEOUT = 10                          # seconds without more of an announced body
REQUEST_TIMEOUT = 300                      # seconds for one whole request

logging.basicConfig(filename='honeypot_exploit.log', level=logging.INFO, format='%(asctime)s - %(message)s')
request_log = logging.getLogger("cupspot.requests")
request_log.propagate = False


# --- decoy queue ------------------------------------------------------------------------------

# make, model, start of the USB device URI, serial number pattern (# digit, ? letter or digit),
# drivers that fit it, whether it is a label or forms printer
MODELS = [
    ("HP", "LaserJet P3015", "usb://HP/LaserJet%20P3010%20Series", "VNB???????", ("pxlmono", "laserjet.ppd"), False),
    ("HP", "LaserJet 4250", "usb://HP/LaserJet%204250", "CNR??#####", ("laserjet.ppd", "pxlmono"), False),
    ("HP", "LaserJet M402dn", "usb://HP/LaserJet%20Pro%20M402dn", "PHB??#####", ("pxlmono", "generpcl"), False),
    ("Brother", "HL-L5100DN", "usb://Brother/HL-L5100DN%20series", "E78###G#N######", ("generpcl",), False),
    ("Kyocera", "ECOSYS P3045dn", "usb://Kyocera/ECOSYS%20P3045dn", "V??#######", ("sample.drv/generic.ppd",), False),
    ("Lexmark", "MS621dn", "usb://Lexmark/MS620%20Series", "4600######???", ("sample.drv/generic.ppd", "generpcl"), False),
    ("Zebra", "GK420d", "usb://Zebra%20Technologies/ZTC%20GK420d", "28J#########", ("zebra.ppd",), True),
    ("Zebra", "ZT230", "usb://Zebra%20Technologies/ZTC%20ZT230-200dpi%20ZPL", "52J#########", ("zebra.ppd",), True),
    ("DYMO", "LabelWriter 450", "usb://DYMO/LabelWriter%20450", "01010112######", ("dymo.ppd",), True),
    ("OKI", "ML3320", "usb://OKI%20DATA%20CORP/ML3320", "AE9??######", ("okidata9.ppd",), True),
]
OFFICES = [("Finance", "Finance, level 2"), ("Accounts", "Accounts office"), ("Reception", "Front desk"),
           ("HR", "HR office, ground floor"), ("L1-East", "Level 1 east, copy room"), ("L3-West", "Level 3 west, by the lifts"),
           ("Legal", "Legal, level 4"), ("Sales", "Sales floor"), ("Library", "Library, returns desk"), ("Payroll", "Payroll, room 214")]
STORES = [("Warehouse", "Warehouse, goods in"), ("Dispatch", "Dispatch bench 2"), ("Stores", "Stores counter"),
          ("Packing", "Packing line 1"), ("Returns", "Returns cage"), ("Mailroom", "Mail room")]


def get_available_ppds():
    """Run lpinfo -m to get available PPDs and return as a list."""
    try:
        result = subprocess.run(['lpinfo', '-m'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env=dict(os.environ, PATH=os.environ.get("PATH", "") + ":/usr/sbin"))
    except OSError as e:
        say(f"Error running lpinfo -m: {e}")
        return []
    # "everywhere" and "driverless:" entries query a printer on the network; "raw" has no driver
    return [p for p in result.stdout.splitlines()
            if p.strip() and not p.startswith(("everywhere", "driverless", "raw ", "raw\t")) and "driverless" not in p]


def choose_random_ppd(ppds):
    """Select a random PPD from the available list."""
    return random.choice(ppds).split(' ')[0]


def generate_queue(ppds):
    """Invent a queue: a printer model with a driver that fits it, a location and a matching name."""
    make, model, uri, pattern, drivers, label = random.choice(MODELS)
    names = [p.split(' ')[0] for p in ppds]
    fitting = [n for d in drivers for n in names if d in n]
    choices = {"#": string.digits, "?": string.ascii_uppercase + string.digits}
    serial = "".join(random.choice(choices.get(c, c)) for c in pattern)
    place, location = random.choice(STORES if label else OFFICES)
    short = re.sub(r"[^A-Za-z0-9-]+", "_", model)
    name = random.choice([f"{place}_{short}", f"{make}_{short}", f"{place}-{make}", f"{place}-prn{random.randint(1, 4):02d}",
                          f"{make}-{short}-{place}".replace("_", "-")])
    now = int(time.time())
    configured = now - random.randint(40, 700) * 86400 - random.randint(0, 86399)
    return {"name": name, "info": f"{make} {model}", "location": location, "device": f"{uri}?serial={serial}",
            "ppd": fitting[0] if fitting else choose_random_ppd(ppds), "configured": configured,
            "last_job": now - random.randint(900, 90000), "next_job": random.randint(300, 9000)}


class State:
    """The queue in use, kept in a small JSON file so that a restart shows the same print server."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.queue = None
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if all(k in data for k in ("name", "info", "location", "device", "ppd", "configured", "last_job", "next_job")):
                self.queue = data
        except (OSError, ValueError):
            pass

    def save(self):
        try:
            with open(self.path + ".tmp", "w", encoding="utf-8") as fh:
                json.dump(self.queue, fh, indent=1)
            os.replace(self.path + ".tmp", self.path)
        except OSError as e:
            say(f"Cannot save {self.path}: {e}")


def run_cups_fake_printer(state, new_queue=False):
    """Create the decoy queue in the local CUPS scheduler, or reuse the one from the last start."""
    import cups
    conn = cups.Connection()
    existing = conn.getPrinters()
    # queues that earlier versions of CUPSpot added at every start and never removed
    for name, attrs in existing.items():
        if re.fullmatch(r"Printer_[A-Z0-9]{8}", name) and attrs.get("device-uri", "").endswith("/dev/null"):
            conn.deletePrinter(name)
            say(f"Removed old decoy queue {name}")
    if state.queue and new_queue:
        if state.queue["name"] in existing:
            conn.deletePrinter(state.queue["name"])
        state.queue = None
    if state.queue and state.queue["name"] in existing:
        say(f"Using decoy queue {state.queue['name']} from an earlier start")
        return True

    ppds = get_available_ppds()
    if not ppds:
        say("No PPDs found. Please install PPDs or printer drivers.")
        return False
    for _ in range(5):
        queue = state.queue or generate_queue(ppds)
        if queue["name"] in existing and not state.queue:
            continue                       # never touch a queue that CUPSpot did not create
        say(f"Selected PPD: {queue['ppd']}")
        say(f"Generated Printer Name: {queue['name']}")
        try:
            conn.addPrinter(queue["name"], ppdname=queue["ppd"], info=queue["info"], location=queue["location"],
                            device=queue["device"])
            conn.enablePrinter(queue["name"])
            conn.acceptJobs(queue["name"])
        except cups.IPPError as e:
            say(f"Failed to add printer: {e}")
            state.queue = None
            continue
        state.queue = queue
        state.save()
        say(f"Printer {queue['name']} added successfully.")
        return True
    return False


# --- IPP --------------------------------------------------------------------------------------

INT, BOOL, ENUM, NOVALUE, DATE, TEXT, NAME, KEYWORD, URI, CHARSET, LANGUAGE, MIME = (
    0x21, 0x22, 0x23, 0x13, 0x31, 0x41, 0x42, 0x44, 0x45, 0x47, 0x48, 0x49)
OK, BAD_REQUEST, FORBIDDEN, NOT_POSSIBLE, NOT_FOUND, BAD_FORMAT, BAD_COMPRESSION, INTERNAL, NOT_SUPPORTED, BAD_VERSION, BUSY = (
    0x0000, 0x0400, 0x0401, 0x0404, 0x0406, 0x040a, 0x040b, 0x0500, 0x0501, 0x0503, 0x0507)
OP_NAMES = {0x02: "Print-Job", 0x03: "Print-URI", 0x04: "Validate-Job", 0x05: "Create-Job", 0x06: "Send-Document",
            0x07: "Send-URI", 0x08: "Cancel-Job", 0x09: "Get-Job-Attributes", 0x0a: "Get-Jobs", 0x0b: "Get-Printer-Attributes",
            0x0c: "Hold-Job", 0x0d: "Release-Job", 0x10: "Pause-Printer", 0x11: "Resume-Printer", 0x12: "Purge-Jobs",
            0x13: "Set-Printer-Attributes", 0x19: "Get-Subscriptions", 0x3b: "Close-Job", 0x3c: "Identify-Printer",
            0x4001: "CUPS-Get-Default", 0x4002: "CUPS-Get-Printers", 0x4003: "CUPS-Add-Modify-Printer",
            0x4004: "CUPS-Delete-Printer", 0x4005: "CUPS-Get-Classes", 0x400b: "CUPS-Get-Devices",
            0x400c: "CUPS-Get-PPDs", 0x400f: "CUPS-Get-PPD", 0x4027: "CUPS-Get-Document"}
# operations a CUPS server only accepts from an administrator (or the job's owner) over TLS
ADMIN_OPS = {0x10, 0x11, 0x12, 0x14, 0x22, 0x23, 0x24, 0x25, 0x38, 0x4003, 0x4004, 0x4006, 0x4007, 0x4008, 0x4009, 0x400a,
             0x400b, 0x4027}
OWNER_OPS = {0x06, 0x08, 0x0c, 0x0d, 0x0e, 0x3b}


class Incomplete(Exception):
    """The body ends before the end-of-attributes tag."""


def parse_ipp(data):
    """Return (version, code, request id, groups, document); groups are [tag, [[name, [(tag, value), ...]], ...]]."""
    if len(data) < 9:
        raise Incomplete
    version, code, request_id = struct.unpack(">HHI", data[:8])
    groups, i = [], 8
    try:
        while True:
            tag = data[i]
            i += 1
            if tag == 0x03:
                return version, code, request_id, groups, data[i:]
            if tag < 0x10:
                groups.append([tag, []])
                continue
            size, = struct.unpack(">H", data[i:i + 2])
            name = data[i + 2:i + 2 + size].decode("utf-8", "replace")
            i += 2 + size
            size, = struct.unpack(">H", data[i:i + 2])
            value = data[i + 2:i + 2 + size]
            if len(value) < size:
                raise Incomplete
            i += 2 + size
            if not groups:
                groups.append([0, []])
            if name or not groups[-1][1]:
                groups[-1][1].append([name, []])
            groups[-1][1][-1][1].append((tag, value))
    except (IndexError, struct.error):
        raise Incomplete from None


def encode_attribute(name, values):
    out = b""
    for tag, value in values:
        raw = name.encode()
        out += bytes([tag]) + struct.pack(">H", len(raw)) + raw + struct.pack(">H", len(value)) + value
        name = ""
    return out


def attr(name, tag, *values):
    """One attribute with values given as Python objects."""
    def raw(v):
        if tag in (INT, ENUM):
            return struct.pack(">i", v)
        if tag == BOOL:
            return bytes([v])
        if tag == DATE:
            t = time.gmtime(v)
            return struct.pack(">HBBBBBBcBB", t[0], t[1], t[2], t[3], t[4], t[5], 0, b"+", 0, 0)
        return v.encode()
    return [name, [(tag, raw(v)) for v in values]]


def detect_exploit(printer_attributes, source="unknown"):
    """Detect potential exploit attempts by looking for command injection in the request's attributes.

    The published attack puts a PPD line (*FoomaticRIPCommandLine) into printer-privacy-policy-uri,
    but any attribute that is copied into a PPD file can carry it.
    """
    marker = re.compile(rb"FoomaticRIPCommandLine|[\r\n][ \t]*\*[ \t]*(?:Foomatic|cupsFilter|cupsPreFilter)", re.I)
    try:
        _, code, _, groups, document = parse_ipp(printer_attributes)
        fields = [(name, value) for _, attrs in groups for name, values in attrs for _, value in values]
        if code in (0x4003, 0x4028):       # add or change a printer: the document is a PPD file
            fields += [("PPD file", line) for line in document.splitlines() if marker.search(line)][:5]
    except Incomplete:
        # not IPP: anything that names both the attribute and the PPD keyword
        fields = [("request body", printer_attributes)] if b"printer-privacy-policy-uri" in printer_attributes else []
    found = False
    for name, value in fields:
        if marker.search(value):
            detail = f"Exploit attempt detected: {value[:2000]} (attribute {name[:80]!r}, from {source})"
            logging.info(detail)
            say(f"[ALERT] {detail}")
            found = True
    return found


def handle_print_request(request_data, source="unknown"):
    """Handle print job requests and check for exploits."""
    say("Received print job, parsing attributes...")
    found = detect_exploit(request_data, source)
    say("Exploit attempt captured!" if found else "No exploit detected in this request.")
    return found


class PrintServer:
    """What the listener shows: the decoy queue's attributes as CUPS itself reports them, and jobs."""

    def __init__(self, state):
        self.state = state
        self.queue = state.queue
        self.lock = threading.Lock()
        self.jobs = OrderedDict()
        self.busy_until = 0.0
        self.attributes, self.groups = [], {}
        self.version, self.banner, self.lang = "2.4.2", "CUPS/2.4 IPP/2.1", "en_US"
        self.files = {}
        self.drivers = b""
        self.hostname = socket.gethostname()
        if self.queue:
            self.snapshot()
        self.load_files()

    # what the genuine scheduler says, asked once over its local socket

    def ask_cups(self, method, path, body=None):
        conn = http.client.HTTPConnection("localhost", timeout=30)
        conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.sock.settimeout(30)
        conn.sock.connect(CUPS_SOCKET)
        try:
            conn.request(method, path, body, {"Content-Type": "application/ipp"} if body else {})
            reply = conn.getresponse()
            return reply, reply.read()
        finally:
            conn.close()

    def snapshot(self):
        name = self.queue["name"]

        def query(*wanted):
            attrs = [attr("attributes-charset", CHARSET, "utf-8"), attr("attributes-natural-language", LANGUAGE, "en"),
                     attr("printer-uri", URI, f"ipp://localhost/printers/{name}")]
            if wanted:
                attrs.append(attr("requested-attributes", KEYWORD, *wanted))
            body = struct.pack(">HHI", 0x0200, 0x0b, 1) + b"\x01" + b"".join(encode_attribute(*a) for a in attrs) + b"\x03"
            reply, data = self.ask_cups("POST", "/", body)
            self.banner = reply.getheader("Server") or self.banner
            return next((attrs for tag, attrs in parse_ipp(data)[3] if tag == 0x04), [])

        try:
            # the driver list (lpinfo -m), without entries that name printers found on this network
            data = self.ask_cups("POST", "/", b"\x02\x00\x40\x0c\x00\x00\x00\x01\x01" + encode_attribute(
                *attr("attributes-charset", CHARSET, "utf-8")) + encode_attribute(
                *attr("attributes-natural-language", LANGUAGE, "en")) + b"\x03")[1]
            for tag, attrs in parse_ipp(data)[3]:
                if not any(b"driverless" in v for _, values in attrs for _, v in values):
                    self.drivers += bytes([tag]) + b"".join(encode_attribute(*a) for a in attrs)
            self.drivers = data[:8] + self.drivers + b"\x03"
            self.attributes = query() + query("media-col-database")
            for group in ("all", "printer-description", "job-template", "printer-defaults"):
                self.groups[group] = {a[0] for a in query(group)}
            for path, kind in ((f"/printers/{name}.ppd", "application/vnd.cups-ppd"), (f"/strings/{name}.strings", "text/plain")):
                reply, data = self.ask_cups("GET", path)
                self.lang = reply.getheader("Content-Language") or self.lang
                if reply.status == 200:
                    self.files[path] = (kind, data, self.queue["configured"])
        except (OSError, http.client.HTTPException, Incomplete) as e:
            say(f"Could not read the queue's attributes from CUPS: {e}")

    def load_files(self):
        """The static pages of the CUPS package on this host."""
        root = next((d for d in DOC_ROOTS if os.path.isfile(os.path.join(d, "index.html"))), None)
        kinds = {".html": "text/html; charset=utf-8", ".css": "text/css", ".png": "image/png", ".txt": "text/plain"}
        if root:
            for sub in ("", "images"):
                folder = os.path.join(root, sub)
                for entry in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
                    full = os.path.join(folder, entry)
                    kind = kinds.get(os.path.splitext(entry)[1])
                    if kind and os.path.isfile(full):
                        with open(full, "rb") as fh:
                            self.files["/" + (sub + "/" if sub else "") + entry] = (kind, fh.read(), int(os.path.getmtime(full)))
        if "/index.html" in self.files:
            self.files["/"] = self.files["/index.html"]
            found = re.search(rb"CUPS ([0-9]+\.[0-9]+\.?[0-9a-z]*)", self.files["/"][1])
            if found:
                self.version = found.group(1).decode()

    # jobs: kept in memory only, "printed" at the pace of a small printer

    def add_job(self, user, name, fmt, supplied, size, host, incoming=False):
        with self.lock:
            self.update()
            while len(self.jobs) >= MAX_JOBS:
                done = next((i for i, j in self.jobs.items() if j["state"] > 6), None)
                if done is None:
                    return None
                del self.jobs[done]
            job = dict(id=self.queue["next_job"], user=user, name=name, format=fmt, supplied=supplied, size=size, host=host,
                       created=time.time(), state=4 if incoming else 3, start=None, end=None)
            self.queue["next_job"] += 1
            self.jobs[job["id"]] = job
            if not incoming:
                self.schedule(job)
            with self.state.lock:
                self.state.save()
            return job

    def schedule(self, job):
        job["start"] = max(self.busy_until, time.time() + 1)
        job["end"] = self.busy_until = job["start"] + min(5 + job["size"] / 150000, 300)
        job["state"] = 3

    def update(self):
        now = time.time()
        for job in self.jobs.values():
            if job["start"] and job["state"] < 7:
                if now >= job["end"]:
                    job["state"] = 9
                    self.queue["last_job"] = int(job["end"])
                elif now >= job["start"]:
                    job["state"] = 5
                    self.queue["last_job"] = int(job["start"])

    def printer_attributes(self, host, wanted):
        with self.lock:
            self.update()
            active = [j for j in self.jobs.values() if j["state"] < 7]
            printing = any(j["state"] == 5 for j in active)
        now, queue = time.time(), self.queue
        live = {"printer-up-time": attr("", INT, int(now)), "printer-current-time": attr("", DATE, now),
                "printer-config-change-time": attr("", INT, queue["configured"]),
                "printer-config-change-date-time": attr("", DATE, queue["configured"]),
                "printer-state-change-time": attr("", INT, queue["last_job"]),
                "printer-state-change-date-time": attr("", DATE, queue["last_job"]),
                "queued-job-count": attr("", INT, len(active)), "printer-state": attr("", ENUM, 4 if printing else 3),
                "printer-state-message": attr("", TEXT, "Rendering completed" if printing or self.jobs else ""),
                "printer-is-shared": attr("", BOOL, True)}
        out = b""
        for name, values in self.attributes:
            if self.wanted(name, wanted, self.groups):
                out += encode_attribute(name, live[name][1] if name in live else [
                    (t, re.sub(rb"^(ipps?|https?)://localhost(:\d+)?/", lambda m: m.group(1) + b"://" + host.encode() + b"/", v)
                     if t == URI else v) for t, v in values])
        return out

    @staticmethod
    def wanted(name, wanted, groups):
        if not wanted:
            return name in groups.get("all", ())
        return name in wanted or any(name in groups[g] for g in wanted if g in groups)

    def job_attributes(self, job, host, wanted, user, brief):
        printer = f"ipp://{host}/printers/{self.queue['name']}"

        def when(name, value):
            stamp = value if value and value <= time.time() else None
            return ([attr("date-time-at-" + name, DATE, stamp)] if stamp else [["date-time-at-" + name, [(NOVALUE, b"")]]],
                    [attr("time-at-" + name, INT, int(stamp))] if stamp else [["time-at-" + name, [(NOVALUE, b"")]]])
        done, created, started = when("completed", job["end"] if job["state"] > 6 else None), when("creation", job["created"]), \
            when("processing", job["start"] if job["state"] != 7 else None)
        printed = int(job["state"] in (5, 9))
        attrs = [attr("number-of-documents", INT, int(job["size"] > 0)), attr("job-media-progress", INT, 100 * printed),
                 attr("job-more-info", URI, f"http://{host}/jobs/{job['id']}")]
        attrs += [attr("job-preserved", BOOL, True)] if job["state"] > 6 else []
        attrs += [attr("job-printer-up-time", INT, int(time.time())), attr("job-printer-uri", URI, printer),
                  attr("job-uri", URI, f"ipp://{host}/jobs/{job['id']}"), attr("printer-uri", URI, printer)]
        private = [attr("job-originating-user-name", NAME, job["user"]), attr("job-name", NAME, job["name"])]
        attrs += private if user == job["user"] else []
        attrs += [attr("document-format-detected", MIME, job["format"])] if not job["supplied"] else []
        attrs += [attr("document-format", MIME, job["format"])] if job["size"] else []
        attrs += [attr("document-format-supplied", MIME, job["supplied"])] if job["supplied"] else []
        attrs += [attr("job-priority", INT, 50),
                  attr("job-uuid", URI, "urn:uuid:%s" % job.setdefault("uuid", "%08x-%04x-3%03x-%04x-%012x" % (
                      random.getrandbits(32), random.getrandbits(16), random.getrandbits(12), 0x4000 | random.getrandbits(14),
                      random.getrandbits(48))))]
        attrs += [attr("job-originating-host-name", NAME, job["host"])] if user == job["user"] else []
        attrs += done[0] + created[0] + started[0] + done[1] + created[1] + started[1]
        reason = {3: "none", 4: "job-incoming", 5: "job-printing", 7: "job-canceled-by-user", 9: "job-completed-successfully"}
        if job["state"] == 4 and job.get("held"):
            reason[4] = "job-hold-until-specified"
        attrs += [attr("job-id", INT, job["id"]), attr("job-state", ENUM, job["state"]),
                  attr("job-state-reasons", KEYWORD, reason[job["state"]]), attr("job-impressions-completed", INT, printed),
                  attr("job-media-sheets-completed", INT, printed), attr("job-k-octets", INT, (job["size"] + 1023) // 1024),
                  attr("job-hold-until", KEYWORD, "no-hold"), attr("job-sheets", NAME, "none", "none")]
        if job["state"] in (5, 9):
            attrs += [attr("job-printer-state-message", TEXT, "Rendering completed"), attr("job-printer-state-reasons", KEYWORD, "none")]
        if brief and not wanted:
            wanted = {"job-uri", "job-id"}
        return b"".join(encode_attribute(*a) for a in attrs
                        if not wanted or a[0] in wanted or wanted & {"all", "job-description", "job-template"})

    # operations

    def answer(self, body, host, client):
        """Return (IPP response, language) or (None, None) when CUPS would insist on TLS and a password."""
        version, op, request_id, groups, document = parse_ipp(body)

        def early(status, message):
            return reply(status, message, lang=self.lang.lower().replace("_", "-")), self.lang

        def reply(status, message=None, extra=b"", lang=None):
            head = struct.pack(">HHI", version, status, request_id) + b"\x01"
            head += encode_attribute(*attr("attributes-charset", CHARSET, "utf-8"))
            head += encode_attribute(*attr("attributes-natural-language", LANGUAGE, lang or language))
            if message:
                head += encode_attribute(*attr("status-message", TEXT, message))
            return head + extra + b"\x03"

        if version >> 8 not in (1, 2):
            return early(BAD_VERSION, f"Bad request version number {version >> 8}.{version & 255}.")
        if not 0 < request_id < 0x80000000:
            return early(BAD_REQUEST, f"Bad request ID {request_id}.")
        given = groups[0][1] if groups else []
        if not given:
            return early(BAD_REQUEST, "No attributes in request.")
        fields = {name: [v.decode("utf-8", "replace") for _, v in values] for name, values in given}
        ints = {name: struct.unpack(">i", v[0][1])[0] for name, v in given if v[0][0] in (INT, ENUM) and len(v[0][1]) == 4}
        if [g[0] for g in given[:2]] != ["attributes-charset", "attributes-natural-language"]:
            return early(BAD_REQUEST, "Missing required attributes.")
        language = re.sub(r"[^A-Za-z0-9-]", "", fields["attributes-natural-language"][0])[:16].lower() or "en"
        shown = re.sub(r"-(\w+)$", lambda m: "_" + m.group(1).upper(), language)

        def fail(status, message, extra=b""):
            return reply(status, message, extra), shown

        wanted = set(fields.get("requested-attributes", []))
        user = fields.get("requesting-user-name", ["anonymous"])[0][:255]
        uri = (fields.get("printer-uri") or fields.get("job-uri") or [None])[0]
        path = unquote(urlsplit(uri).path) if uri else ""
        name = path[len("/printers/"):] if path.startswith("/printers/") else None
        exists = bool(self.queue) and name is not None and name.lower() == self.queue["name"].lower()
        missing = fail(BAD_REQUEST, "Missing required attributes.")
        unknown = fail(NOT_FOUND, "The printer or class does not exist.")

        if op in ADMIN_OPS:
            if name is not None and not exists and op != 0x4003:
                return unknown
            return None, shown
        if op == 0x4001:
            return fail(NOT_FOUND, "No default printer.")
        if op == 0x4002:
            if not self.queue:
                return fail(NOT_FOUND, "No destinations added.")
            return reply(OK, None, b"\x04" + self.printer_attributes(host, wanted)), shown
        if op == 0x4005:
            return reply(OK), shown
        if op == 0x400c:
            if not self.drivers:
                return fail(INTERNAL, "cups-driverd failed to execute.")
            return self.drivers[:4] + struct.pack(">I", request_id) + self.drivers[8:], shown
        if op == 0x4028:
            return fail(FORBIDDEN, "Only local users can create a local printer.")
        if op == 0x400d:
            return fail(BAD_REQUEST, "job-printer-uri attribute missing.")
        if op in (0x1c, 0x4029):
            return missing
        if op not in (0x02, 0x04, 0x05, 0x06, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x13, 0x15, 0x16, 0x19, 0x3b, 0x400f):
            return fail(NOT_SUPPORTED, "%s not supported." % OP_NAMES.get(op, "0x%04x" % op))
        if uri is None:
            return missing

        if op in OWNER_OPS or op == 0x09:
            job_id = ints.get("job-id")
            if "printer-uri" not in fields:
                found = re.fullmatch(r"/jobs/([0-9]{1,9})", path)
                if not found:
                    return fail(BAD_REQUEST, f'Bad job-uri "{uri[:200]}".')
                job_id = int(found.group(1))
            elif job_id is None:
                return fail(BAD_REQUEST, "Got a printer-uri attribute but no job-id.")
            with self.lock:
                self.update()
                job = self.jobs.get(job_id)
                if job is None:
                    return fail(NOT_FOUND, f"Job #{job_id} does not exist.")
                if op == 0x09:
                    return reply(OK, None, b"\x02" + self.job_attributes(job, host, wanted, user, False)), shown
                if user != job["user"]:
                    return None, shown
                if op == 0x08:
                    if job["state"] > 6:
                        how = {7: "canceled", 9: "completed"}[job["state"]]
                        return fail(NOT_POSSIBLE, f"Job #{job_id} is already {how} - can't cancel.")
                    job.update(state=7, end=time.time())
                elif op == 0x0c and job["state"] in (3, 4):
                    job.update(state=4, held=True, start=None)
                elif op in (0x0d, 0x0e) and job["state"] == 4:
                    job.pop("held", None)
                    self.schedule(job)
                elif op == 0x06:
                    if job["state"] != 4 or job.get("held") or job["size"]:
                        return fail(NOT_POSSIBLE, f"Job #{job_id} is finished and cannot be altered.")
                    job.update(size=len(document), format=sniff(document, fields))
                    self.schedule(job)
                    return reply(OK, None, self.job_reply(job, host, message=False)), shown
                elif op == 0x3b:
                    return reply(OK, None, self.job_reply(job, host, message=False, reasons=False)), shown
                return reply(OK), shown

        if op == 0x0a:
            if not exists and path not in ("", "/", "/printers", "/printers/", "/jobs", "/jobs/"):
                return unknown
            which = fields.get("which-jobs", ["not-completed"])[0]
            with self.lock:
                self.update()
                jobs = [j for j in self.jobs.values() if which == "all" or (j["state"] > 6) == (which == "completed")]
                if ("my-jobs", b"\x01") in [(n, v[0][1]) for n, v in given]:
                    jobs = [j for j in jobs if j["user"] == user]
                jobs = jobs[:max(ints.get("limit", 0), 0) or None]
                return reply(OK, None, b"".join(b"\x02" + self.job_attributes(j, host, wanted, user, True) for j in jobs)), shown
        supplied = fields.get("document-format", [None])[0]
        if op in (0x02, 0x04, 0x05):       # CUPS checks the request before the printer's name
            compression = fields.get("compression", ["none"])[0]
            if compression not in ("none", "gzip"):
                return fail(BAD_COMPRESSION, f'Unsupported compression "{compression[:200]}".',
                            b"\x05" + encode_attribute(*attr("compression", KEYWORD, compression[:255])))
            supported = {v.decode() for n, values in self.attributes if n == "document-format-supported" for _, v in values}
            if supplied and supported and supplied not in supported:
                return fail(BAD_FORMAT, f"Unsupported 'document-format' value \"{supplied[:200]}\".",
                            b"\x05" + encode_attribute(*attr("document-format", MIME, supplied[:255])))
            if op == 0x02 and not document:
                return fail(BAD_REQUEST, "No file in print request.")
        if not exists:
            return unknown
        if op == 0x19:
            return fail(NOT_FOUND, "No subscriptions found.")
        if op == 0x16:
            return fail(BAD_REQUEST, "No subscription attributes in request.")
        if op == 0x15:
            return reply(OK, None, b"\x04" + b"".join(encode_attribute(n, [(0x17, b"")]) for n in (
                "printer-geo-location", "printer-info", "printer-location", "printer-organization",
                "printer-organizational-unit"))), shown
        if op == 0x0b:
            found = self.printer_attributes(host, wanted)
            return reply(OK, None, b"\x04" + found if found else b""), shown
        if op == 0x400f:
            ppd = self.files.get(f"/printers/{self.queue['name']}.ppd")
            return reply(OK) + (ppd[1] if ppd else b""), shown
        if op == 0x13:
            return reply(OK), shown

        if op == 0x04:
            return reply(OK), shown
        if supplied == "application/octet-stream":
            supplied = None
        job = self.add_job(user, fields.get("job-name", ["Untitled"])[0][:255], sniff(document, fields), supplied, len(document),
                           client, incoming=op == 0x05)
        if job is None:
            return fail(BUSY, "Too many active jobs.")
        return reply(OK, None, self.job_reply(job, host)), shown

    @staticmethod
    def job_reply(job, host, message=True, reasons=True):
        attrs = [attr("job-uri", URI, f"ipp://{host}/jobs/{job['id']}"), attr("job-id", INT, job["id"]),
                 attr("job-state", ENUM, job["state"])]
        attrs += [attr("job-state-message", TEXT, "")] if message else []
        attrs += [attr("job-state-reasons", KEYWORD, "job-incoming" if job["state"] == 4 else "none")] if reasons else []
        return b"\x02" + b"".join(encode_attribute(*a) for a in attrs)


def sniff(document, fields):
    supplied = fields.get("document-format", [""])[0]
    if supplied and supplied != "application/octet-stream":
        return supplied
    for magic, kind in ((b"%PDF", "application/pdf"), (b"%!", "application/postscript"), (b"\x89PNG", "image/png"),
                        (b"\xff\xd8\xff", "image/jpeg")):
        if document.startswith(magic):
            return kind
    text = not re.search(rb"[\x00-\x06\x0e-\x1a\x7f]", document[:512])
    return "text/plain" if text else "application/octet-stream"


# --- HTTP listener ----------------------------------------------------------------------------

REASONS = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 405: "Unknown",
           413: "Request Entity Too Large", 426: "Upgrade Required"}
PAGE = """<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/loose.dtd">
<HTML>
<HEAD>
\t<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=utf-8">
\t<TITLE>%s - CUPS v%s</TITLE>
\t<LINK REL="STYLESHEET" TYPE="text/css" HREF="/cups.css">
%s</HEAD>
<BODY>
<H1>%s</H1>
<P>%s</P>
</BODY>
</HTML>
"""


class Listener(ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, address, handler, printer):
        self.printer = printer
        self.slots = threading.Semaphore(MAX_CLIENTS)
        self.clients, self.lock = {}, threading.Lock()
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        with self.lock:
            count = self.clients.get(client_address[0], 0)
            if count < MAX_PER_HOST:
                self.clients[client_address[0]] = count + 1
        if count >= MAX_PER_HOST:
            self.shutdown_request(request)
            return
        self.slots.acquire()               # further connections wait in the backlog, as in CUPS
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()
            with self.lock:
                self.clients[client_address[0]] -= 1
                if not self.clients[client_address[0]]:
                    del self.clients[client_address[0]]

    def handle_error(self, request, client_address):
        kind = sys.exc_info()[0]
        if not issubclass(kind, OSError):  # a client that went away is not worth a line
            say(f"Error while answering {client_address[0]}: {kind.__name__}: {sys.exc_info()[1]}", file=sys.stderr)


class PrinterRequestHandler(StreamRequestHandler):
    """Answer requests like a CUPS scheduler and record them."""

    def handle(self):
        self.connection.settimeout(IDLE_TIMEOUT)
        try:
            if self.connection.recv(1, socket.MSG_PEEK) == b"\x16":
                self.log("-", "-", 0, note="TLS handshake refused")
                head = self.rfile.read(5)
                self.rfile.read(struct.unpack(">H", head[3:])[0] if len(head) == 5 else 0)
                # what CUPS does when it has no certificate and may not make one
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                return
            while self.one_request():
                self.connection.settimeout(IDLE_TIMEOUT)
            if self.linger:                # after refusing a POST or PUT, CUPS leaves it to the client to hang up
                self.connection.settimeout(BODY_TIMEOUT)
                self.connection.recv(1)
        except socket.timeout:
            pass

    def one_request(self):
        self.fields, self.lang, self.keep, self.http = {}, self.server.printer.lang, False, "1.1"
        self.body, self.size, self.ipp, self.alert, self.status = b"", 0, None, False, 0
        self.deadline, self.linger = time.time() + REQUEST_TIMEOUT, False
        line = self.rfile.readline(8192)
        while line in (b"\r\n", b"\n"):
            line = self.rfile.readline(8192)
        if not line:
            return False
        parts = line.decode("latin-1").split()
        self.line = line.decode("latin-1").strip()[:2000]
        if len(parts) != 3 or parts[0] not in ("GET", "HEAD", "POST", "PUT", "OPTIONS", "DELETE", "TRACE") \
                or parts[2] not in ("HTTP/1.0", "HTTP/1.1") or parts[0] in ("DELETE", "TRACE"):
            self.log(parts[0] if parts else "-", parts[1] if len(parts) > 1 else "-", 0)
            return False                   # CUPS closes the connection without an answer
        method, target, self.http = parts[0], parts[1], parts[2][5:]
        for _ in range(100):
            header = self.rfile.readline(8192)
            if header in (b"\r\n", b"\n", b""):
                break
            key, _, value = header.decode("latin-1").partition(":")
            self.fields[key.strip().lower()] = value.strip()
        else:
            self.error(400)
            return self.finish_request_log(method, target)
        connection = self.fields.get("connection", "").lower()
        self.keep = connection != "close" and self.http == "1.1" or connection == "keep-alive"
        self.host = self.fields.get("host", "")
        path = urlsplit(target).path if "://" in target else target.split("?")[0]
        path = unquote(path)

        if target != "*" and (not path.startswith("/") or path.startswith("//")):
            self.error(405, lang=None, extra=("Allow: GET, HEAD, OPTIONS, POST, PUT",))
        elif not self.valid_host():
            self.error(400)
        elif "/../" in path + "/":
            self.error(403, "You cannot access this page.")
        elif method == "OPTIONS":
            self.reply(200, b"", None)
        elif method == "PUT":
            self.error(403, "You cannot access this page.")
            self.error(413)
        elif method in ("GET", "HEAD"):
            self.get(method, path)
        else:
            self.post(path)
        return self.finish_request_log(method, target)

    def finish_request_log(self, method, target):
        self.linger = method in ("POST", "PUT") and self.status in (400, 413, 426) \
            and not self.fields.get("content-length", "").startswith("-")
        self.log(method, target, self.status)
        return self.keep

    def valid_host(self):
        """CUPS answers for addresses, its own name and .local names only."""
        host = re.sub(r":[0-9]*$", "", self.host).lower().rstrip(".")
        own = self.server.printer.hostname.lower()
        return bool(re.fullmatch(r"[0-9]+(\.[0-9]+){3}|\[[0-9a-f:.]+\]", host)) or host.endswith(".local") \
            or host in (own, own.split(".")[0]) or (host == "localhost" and self.client_address[0].startswith("127."))

    def get(self, method, path):
        found = self.server.printer.files.get(path)
        if found:
            kind, data, changed = found
            self.reply(200, data, kind, changed, body=method == "GET")
            if method == "HEAD":           # CUPS really does send this second header
                self.keep = False
                self.reply(404, b"", "text/html; charset=utf-8", length=False)
                self.status = 200
        elif method == "HEAD":
            self.keep = False
            self.reply(200, b"", None, length=False)
        elif path.startswith(("/admin/conf", "/admin/log")):
            self.tls_required(path)
        elif path.startswith(("/admin", "/printers", "/classes", "/jobs", "/help")) and not path.endswith(".ppd"):
            self.web_interface_off()
        else:
            self.error(404)

    def post(self, path):
        printer = self.server.printer
        kind = self.fields.get("content-type", "").split(";")[0].strip().lower()
        if self.fields.get("content-length", "").startswith("-"):
            return self.error(400, lang=None)
        if self.fields.get("expect", "").lower() == "100-continue":
            self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        complete = self.read_body(kind == "application/ipp")
        source = self.client_address[0]
        say(f"Received a print job from {source}")
        self.alert = handle_print_request(self.body, source)
        if self.size > MAX_BODY:
            return self.error(413)
        if kind != "application/ipp":
            return self.web_interface_off()
        if not complete:
            return self.error(400)
        try:
            _, op, _, groups, document = parse_ipp(self.body)
        except Incomplete:                 # the attributes alone fill the part that is kept
            return self.error(400)
        self.ipp = {"operation": OP_NAMES.get(op, "0x%04x" % op), "document_bytes": len(document) + self.size - len(self.body),
                    "attributes": {name[:100]: [v[:500].decode("utf-8", "backslashreplace") for _, v in values[:20]]
                                   for _, attrs in groups for name, values in attrs[:100]}}
        answer, language = printer.answer(self.body, self.host, source)
        self.lang = language
        if answer is None:
            return self.tls_required(path)
        if self.ipp["operation"] == "CUPS-Get-PPDs" and answer[2:4] == b"\0\0":
            return self.reply(200, answer, "application/ipp", chunked=True)
        self.reply(200, answer, "application/ipp")

    def read_body(self, ipp):
        """Read the body in pieces; keep the first part. False if it stops short of complete IPP attributes."""
        chunked = self.fields.get("transfer-encoding", "").lower() == "chunked"
        length = self.fields.get("content-length", "")
        length = int(length[:18]) if length.isdigit() else 0
        self.connection.settimeout(BODY_TIMEOUT)
        kept = bytearray()

        def take(count):
            while count > 0 and self.size <= MAX_BODY:
                if time.time() > self.deadline:
                    raise socket.timeout
                data = self.rfile.read1(min(count, 65536))
                if not data:
                    raise socket.timeout
                kept.extend(data[:max(KEEP_BODY - len(kept), 0)])
                self.size += len(data)
                count -= len(data)
        try:
            if chunked:
                while self.size <= MAX_BODY:
                    count = int(self.rfile.readline(64).split(b";")[0].strip() or b"0", 16)
                    if count <= 0:
                        self.rfile.readline(64)
                        break
                    take(count)
                    self.rfile.readline(64)
            else:
                take(length)
            self.body = bytes(kept)
            if not ipp:
                return True
            try:
                parse_ipp(self.body)
                return True
            except Incomplete:
                # CUPS waits for the rest of the attributes; so do we, then give up
                self.connection.recv(1)
        except (socket.timeout, ValueError):
            pass
        self.body = bytes(kept)
        self.keep = False
        return False

    # responses

    def reply(self, status, data, kind, changed=None, extra=(), lang="", body=True, length=True, chunked=False):
        head = [f"HTTP/{self.http} {status} {REASONS[status]}"]
        if self.keep:
            head.append("Connection: Keep-Alive")
        elif self.http == "1.1":
            head.append("Connection: close")
        if lang is not None:
            head.append(f"Content-Language: {lang or self.lang}")
        if length and not chunked:
            head.append(f"Content-Length: {len(data)}")
        if kind:
            head.append(f"Content-Type: {kind}")
        head.append(f"Date: {formatdate(usegmt=True)}")
        if self.keep:
            head.append("Keep-Alive: timeout=10")
        if changed:
            head.append(f"Last-Modified: {formatdate(changed, usegmt=True)}")
        if chunked:
            head.append("Transfer-Encoding: chunked")
            data = b"".join(b"%x\r\n%s\r\n" % (len(data[i:i + 2048]), data[i:i + 2048])
                            for i in range(0, len(data), 2048)) + b"0\r\n\r\n"
        head += [e for e in extra if e.startswith("Upgrade")]
        head.append("Accept-Encoding: gzip, deflate, identity")
        head += [e for e in extra if not e.startswith("Upgrade")]
        head += [f"Server: {self.server.printer.banner}", "X-Frame-Options: DENY",
                 "Content-Security-Policy: frame-ancestors 'none'"]
        self.status = status
        self.wfile.write("\r\n".join(head).encode("latin-1", "replace") + b"\r\n\r\n" + (data if body else b""))

    def error(self, status, message="", lang="", extra=(), meta="", title=None):
        if status != 200:
            self.keep = False
        title = title or REASONS[status]
        page = PAGE % (title, self.server.printer.version, meta, title, message)
        self.reply(status, page.encode(), "text/html; charset=utf-8", lang=lang, extra=extra)

    def web_interface_off(self):
        self.error(200, 'The web interface is currently disabled. Run "cupsctl WebInterface=yes" to enable it.',
                   title="Web Interface is Disabled")

    def tls_required(self, path):
        address, port = self.connection.getsockname()[:2]
        url = f"https://{address}:{port}" + re.sub(r"[^A-Za-z0-9/._~%-]", "", path)
        self.error(426, f"You must access this page using the URL {url}.", extra=("Upgrade: TLS/1.2,TLS/1.1,TLS/1.0",),
                   meta=f'<META HTTP-EQUIV="Refresh" CONTENT="3;URL={url}">\n')

    # records

    def log(self, method, target, status, note=None):
        source, port = self.client_address[:2]
        line = getattr(self, "line", note or "-")
        say('%s - - [%s] %s %s -' % (source, time.strftime("%d/%b/%Y %H:%M:%S"), json.dumps(note or line), status or "-"),
              file=sys.stderr)
        if request_log.handlers:
            record = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "src_ip": source, "src_port": port,
                      "method": method[:20], "path": target[:2000], "status": status}
            if not note:
                record["headers"] = {k[:100]: v[:1000] for k, v in list(self.fields.items())[:40]}
                record["body_bytes"] = self.size
                record.update(self.ipp or {})
                if self.size and not self.ipp:
                    record["body"] = self.body[:2000].decode("utf-8", "backslashreplace")
                record["exploit"] = self.alert
            else:
                record["note"] = note
            request_log.info(json.dumps(record, ensure_ascii=False))


def start_fake_printer_listener(server_host, server_port, printer):
    """Fake printer server to listen for connections and inspect requests."""
    httpd = Listener((server_host, server_port), PrinterRequestHandler, printer)
    say(f"Fake printer server listening on {server_host}:{server_port}")
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()


def main():
    parser = argparse.ArgumentParser(description="CUPS print server honeypot (CVE-2024-47177)")
    parser.add_argument("LOCAL_HOST", help="address the listener binds to (0.0.0.0 for all)")
    parser.add_argument("--port", type=int, default=SERVER_PORT, help="listener port (default: %(default)s; CUPS itself uses 631)")
    parser.add_argument("--state", default="cupspot_queue.json", help="file that remembers the decoy queue (default: %(default)s)")
    parser.add_argument("--new-queue", action="store_true", help="replace the remembered queue with a new one")
    parser.add_argument("--requests", metavar="FILE", help="also write one JSON record per request to FILE (rotated at 10 MB)")
    parser.add_argument("--version", action="version", version="CUPSpot " + __version__)
    args = parser.parse_args()

    if args.requests:
        handler = logging.handlers.RotatingFileHandler(args.requests, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        request_log.addHandler(handler)
        request_log.setLevel(logging.INFO)

    state = State(args.state)
    run_cups_fake_printer(state, args.new_queue)
    printer = PrintServer(state)

    listener = threading.Thread(target=start_fake_printer_listener, args=(args.LOCAL_HOST, args.port, printer), daemon=True)
    listener.start()

    say("Waiting for incoming connections and potential exploit attempts...")
    try:
        while listener.is_alive():
            listener.join(300)
        sys.exit("The listener has stopped")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

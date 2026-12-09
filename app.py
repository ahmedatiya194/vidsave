#!/usr/bin/env python3
"""Single-user video downloader. Paste a link, get an mp4 on the phone."""
import os, re, sys, json, socket, subprocess, threading, time, uuid, shutil, ipaddress, zipfile
import urllib.request
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlparse, quote

from flask import Flask, request, jsonify, send_file, abort, Response

import netguard

BASE = Path(__file__).resolve().parent
STATIC = BASE / "static"
WORK = Path(os.environ.get("DL_WORK", "/tmp/dlwork"))
WORK.mkdir(parents=True, exist_ok=True)

TTL_SECONDS = 1800
MAX_CONCURRENT = 2
MAX_FILESIZE = "600M"
MAX_DURATION = 3600
PER_IP_PER_HOUR = 25
IMAGE_EXT = (".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".heic", ".avif")
STALL_SECONDS = 70      # a job that makes no progress this long is killed
HARD_SECONDS = 280      # absolute cap for one download

TOKEN = (os.environ.get("DL_TOKEN") or "").strip()
if len(TOKEN) < 24:
    raise SystemExit("DL_TOKEN missing or too short - the service will not start without its gate")
P = "/" + TOKEN

app = Flask(__name__, static_folder=None)

JOBS = {}
LOCK = threading.Lock()
SEM = threading.Semaphore(MAX_CONCURRENT)
HITS = defaultdict(list)


def rate_ok(ip):
    now = time.time()
    with LOCK:
        recent = [t for t in HITS[ip] if now - t < 3600]
        if len(recent) >= PER_IP_PER_HOUR:
            HITS[ip] = recent
            return False
        recent.append(now)
        HITS[ip] = recent
        return True


# links to private, invite-only or joined Telegram content: never fetched
PRIVATE_LINK = re.compile(r"(^|//)(t|telegram)\.me/(\+|joinchat/|c/|s/)|(^|//)telegram\.dog/", re.I)


def clean_url(raw):
    """Return (url, None) when the link is allowed, else (None, reason)."""
    u = (raw or "").strip()
    if not u or len(u) > 2000:
        return None, "bad"
    if not re.match(r"^https?://", u, re.I):
        return None, "bad"
    parts = urlparse(u)
    host = parts.hostname or ""
    if not host or "." not in host:
        return None, "bad"
    if PRIVATE_LINK.search(u):
        return None, "private"
    try:
        netguard.resolve_public(host, parts.port or (443 if parts.scheme.lower() == "https" else 80))
    except netguard.Blocked as exc:
        reason = "dns" if str(exc).startswith("cannot resolve") else "blocked"
        return None, reason
    return u, None


ERRORS = [
    (r"sign in to confirm|confirm you.{0,3}re not a bot", "يوتيوب رافض التحميل من السيرفر دلوقتي. جرّب موقع تاني أو لينك تاني."),
    (r"private video|this video is private|is private", "الفيديو ده خاص، مش متاح للتحميل."),
    (r"login required|requires authentication|log ?in to|sign in to view|account is required|please log in", "الموقع بيطلب تسجيل دخول للفيديو ده، فمش هينفع يتحمّل."),
    (r"not available in your country|geo.?restrict|blocked in your country|not available in your region", "الفيديو مش متاح في مصر."),
    (r"age.?restrict|confirm your age|inappropriate for some users", "الفيديو مقفول بسبب السن."),
    (r"unsupported url|no suitable inf(o|ormation) ?extractor|is not a valid url|unable to extract", "اللينك ده مش مدعوم."),
    (r"video unavailable|has been removed|no longer available|http error 404|not found|does not exist", "الفيديو مش موجود أو اتمسح."),
    (r"max.?filesize|larger than|file is larger", "الفيديو أكبر من 600 ميجا، صعب يتحمّل على السيرفر."),
    (r"duration|longer than", "الفيديو أطول من ساعة."),
    (r"timed out|timeout|connection (refused|reset)|temporary failure|network is unreachable|http error 5\d\d", "الموقع مش بيرد دلوقتي. جرّب تاني بعد شوية."),
    (r"http error 403|forbidden", "الموقع رفض الطلب. جرّب تاني أو لينك تاني."),
    (r"failed to extract any player response|sign in to confirm|confirm you.{0,3}re not a bot",
     "يوتيوب رافض يسلّم الفيديو لسيرفر. ده مش عيب في اللينك، يوتيوب نفسه بيقفل التحميل من السيرفرات."),
    (r"unable to extract next\.?js data", "سناب شات غيّر صفحته والأداة مش قادرة تقراها دلوقتي. اللينك صح بس التحميل منه واقف."),
    (r"impersonate|curl_cffi", "السيرفر ناقصه أداة مطلوبة للموقع ده."),
]


def arabic_error(text):
    low = (text or "").lower()
    for pattern, msg in ERRORS:
        if re.search(pattern, low):
            return msg
    return "مش قادر أحمّل الفيديو ده. جرّب لينك تاني."


def _note_denials(jid, guard):
    """Keep a record when the network gate refused something mid-job."""
    try:
        denied = guard.summary().get("denied") or []
    except Exception:
        denied = []
    if denied:
        with LOCK:
            job = JOBS.get(jid)
            if job:
                job["log"] = ("gate refused: " + "; ".join(denied[:5]))[:1200]


def set_job(jid, **kw):
    with LOCK:
        job = JOBS.get(jid)
        if job:
            job.update(kw)


def cleanup_job(jid):
    with LOCK:
        job = JOBS.pop(jid, None)
    if job:
        shutil.rmtree(job["dir"], ignore_errors=True)


def reaper():
    while True:
        time.sleep(60)
        now = time.time()
        with LOCK:
            stale = [jid for jid, j in JOBS.items() if now - j["created"] > TTL_SECONDS]
        for jid in stale:
            cleanup_job(jid)


def run_download(jid, url):
    guard = netguard.GuardProxy().start()
    try:
        _run_download(jid, url, guard)
    finally:
        guard.stop()
        _note_denials(jid, guard)


def _run_download(jid, url, guard):
    outdir = Path(JOBS[jid]["dir"])
    cmd = [
        "yt-dlp",
        "--ignore-config",
        "--proxy", guard.url,
        "--impersonate", "chrome",
        "--no-playlist", "--no-warnings", "--newline", "--progress", "--no-part",
        "--socket-timeout", "15", "--retries", "1", "--fragment-retries", "3",
        "--max-filesize", MAX_FILESIZE,
        "--match-filter", "duration<?%d" % MAX_DURATION,
        "-f", "bv*[ext=mp4]+ba[ext=m4a]/b[ext=mp4]/bv*+ba/b",
        "--merge-output-format", "mp4",
        "--progress-template", "dl:%(progress._percent_str)s|%(progress._speed_str)s|%(progress._eta_str)s",
        "-o", "%(title).60B.%(ext)s",
        "--paths", str(outdir),
        url,
    ]
    tail = []
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1, errors="replace")
        started = time.time()
        last_seen = [time.time()]

        def watchdog():
            while proc.poll() is None:
                time.sleep(3)
                idle = time.time() - last_seen[0]
                if idle > STALL_SECONDS or (time.time() - started) > HARD_SECONDS:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    return

        threading.Thread(target=watchdog, daemon=True).start()
        for line in proc.stdout:
            last_seen[0] = time.time()
            line = line.rstrip()
            if not line:
                continue
            if line.startswith("dl:"):
                parts = line[3:].split("|")
                try:
                    p = float(re.sub(r"[^\d.]", "", parts[0]))
                except (ValueError, IndexError):
                    p = None
                if p is not None:
                    set_job(jid, percent=round(p, 1),
                            speed=parts[1].strip() if len(parts) > 1 else "",
                            eta=parts[2].strip() if len(parts) > 2 else "")
            else:
                tail.append(line)
                if len(tail) > 40:
                    tail.pop(0)
        proc.wait(timeout=600)
        rc = proc.returncode
    except Exception as exc:
        set_job(jid, status="error", error="مش قادر أحمّل الفيديو ده. جرّب تاني.", log=str(exc)[:400])
        return

    files = [f for f in outdir.glob("*")
             if f.is_file() and f.suffix.lower() in (".mp4", ".mkv", ".webm", ".mov")]
    if rc != 0 or not files:
        msg = arabic_error("\n".join(tail))
        if not tail or not any(w in "\n".join(tail).lower() for w in ("error", "unable", "sign in", "private")):
            msg = "الموقع خد وقت طويل وماردّش. جرّب لينك تاني أو موقع تاني."
        set_job(jid, status="error", error=msg, log="\n".join(tail)[-1200:])
        return

    best = max(files, key=lambda f: f.stat().st_size)
    if best.suffix.lower() != ".mp4":
        set_job(jid, status="error", error="الملف نزل بصيغة مش مناسبة للتليفون. جرّب لينك تاني.")
        return
    set_job(jid, status="done", percent=100.0, path=str(best),
            filename=best.name, size=best.stat().st_size, site=urlparse(url).hostname)


IG_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
         "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")


def _ig_pick(thumbnails):
    """Instagram sends the same photo at many sizes. Keep one URL per photo:
    the untouched original when present, else the biggest scaled copy."""
    best = {}
    for t in thumbnails:
        u = (t or {}).get("url") or ""
        if not u.startswith("http"):
            continue
        key = u.split("?")[0]
        size = 0
        m = re.search(r"_p(\d+)", u)
        if m:
            size = int(m.group(1))
        if "dst-jpg_e35" not in u:
            size = 99999  # the original, uncropped
        if key not in best or size > best[key][0]:
            best[key] = (size, u)
    return [u for _, u in best.values()]


def _ig_images(url, outdir, guard=None):
    """Instagram photo posts: gallery-dl gets bounced to the login page, but
    yt-dlp's public web route still returns the post, just with no video.
    Ask it for the metadata and keep the pictures it lists."""
    cmd = [sys.executable, "-m", "yt_dlp", "-J", "--ignore-no-formats-error",
           "--ignore-config", "--no-warnings", "--impersonate", "chrome",
           "--socket-timeout", "20"]
    if guard is not None:
        cmd += ["--proxy", guard.url]
    cmd.append(url)
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout
        data = json.loads(out)
    except Exception:
        return []
    entries = data.get("entries") or [data]
    got = []
    n = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for u in _ig_pick(entry.get("thumbnails") or [])[:4]:
            n += 1
            dest = outdir / ("%03d_%s.jpg" % (n, re.sub(r"[^A-Za-z0-9_-]", "", entry.get("id") or "image")))
            try:
                blob = netguard.guarded_urlopen(u, timeout=40, max_bytes=80 * 1024 * 1024,
                                                headers={"User-Agent": IG_UA,
                                                         "Referer": "https://www.instagram.com/"})
                if len(blob) < 4000:
                    n -= 1
                    continue
                dest.write_bytes(blob)
                got.append(dest)
            except Exception:
                n -= 1
                continue
    return got


def run_images(jid, url):
    guard = netguard.GuardProxy().start()
    try:
        _run_images(jid, url, guard)
    finally:
        guard.stop()
        _note_denials(jid, guard)


def _run_images(jid, url, guard):
    """gallery-dl: one image or a whole album/board."""
    outdir = Path(JOBS[jid]["dir"])
    if (urlparse(url).hostname or "").lower().endswith("instagram.com"):
        early = _ig_images(url, outdir, guard)
        if early:
            _finish_images(jid, url, early)
            return
    cmd = [
        sys.executable, "-m", "gallery_dl", "--config-ignore", "--no-mtime", "--no-part",
        "--retries", "2", "--proxy", guard.url, "--http-timeout", "30",
        "--filesize-max", "80M",
        "--dest", str(outdir),
        "-o", "filename={num:>03}_{filename}.{extension}",
        "-o", "directory=[]",
        "-o", "sleep-request=1",
        url,
    ]
    tail = []
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1, errors="replace")
        started = time.time()
        last_seen = [time.time()]

        def watchdog():
            while proc.poll() is None:
                time.sleep(3)
                if (time.time() - last_seen[0]) > STALL_SECONDS or (time.time() - started) > HARD_SECONDS:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    return

        threading.Thread(target=watchdog, daemon=True).start()
        for line in proc.stdout:
            last_seen[0] = time.time()
            line = line.rstrip()
            if line:
                tail.append(line)
                if len(tail) > 40:
                    tail.pop(0)
        proc.wait(timeout=300)
        rc = proc.returncode
    except Exception as exc:
        set_job(jid, status="error", error="مش قادر أنزّل الصور دي. جرّب تاني.", log=str(exc)[:400])
        return

    files = [f for f in outdir.rglob("*") if f.is_file() and f.suffix.lower() in IMAGE_EXT]
    if not files:
        set_job(jid, status="error", error=arabic_error("\n".join(tail)), log="\n".join(tail)[-1200:])
        return

    _finish_images(jid, url, files)


def _finish_images(jid, url, files):
    outdir = Path(JOBS[jid]["dir"])
    files = sorted(files)
    if len(files) == 1:
        one = files[0]
        set_job(jid, status="done", percent=100.0, path=str(one), filename=one.name.replace("None_", ""),
                size=one.stat().st_size, mimetype="image/jpeg" if one.suffix.lower() in (".jpg", ".jpeg") else "image/" + one.suffix.lstrip(".").lower(),
                site=urlparse(url).hostname)
        return

    zip_path = outdir / ("images-%s.zip" % jid[:8])
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for f in files:
            z.write(f, arcname=f.name.replace("None_", ""))
    set_job(jid, status="done", percent=100.0, path=str(zip_path), filename=zip_path.name,
            size=zip_path.stat().st_size, mimetype="application/zip", count=len(files),
            site=urlparse(url).hostname)


def _guarded(jid, url, kind):
    SEM.acquire()
    try:
        if kind == "image":
            run_images(jid, url)
        else:
            run_download(jid, url)
    finally:
        SEM.release()


def start_job(url, kind="video"):
    jid = uuid.uuid4().hex
    d = WORK / jid
    d.mkdir(parents=True, exist_ok=True)
    with LOCK:
        JOBS[jid] = {"id": jid, "created": time.time(), "status": "working", "percent": 0.0,
                     "dir": str(d), "url": url, "site": urlparse(url).hostname,
                     "speed": "", "eta": "", "filename": None, "size": 0, "error": None,
                     "kind": kind, "mimetype": "video/mp4", "count": 0}
    threading.Thread(target=lambda: _guarded(jid, url, kind), daemon=True).start()
    return jid


@app.get(P + "/")
def index():
    return Response((STATIC / "index.html").read_text(encoding="utf-8"),
                    mimetype="text/html; charset=utf-8",
                    headers={"Cache-Control": "no-cache"})


@app.get(P + "/share")
def share():
    return Response((STATIC / "index.html").read_text(encoding="utf-8"),
                    mimetype="text/html; charset=utf-8",
                    headers={"Cache-Control": "no-cache"})


@app.get(P + "/manifest.webmanifest")
def manifest():
    data = json.loads((STATIC / "manifest.webmanifest").read_text(encoding="utf-8"))
    data["start_url"] = P + "/"
    data["scope"] = P + "/"
    target = data.get("share_target") or {}
    target["action"] = P + "/share"
    data["share_target"] = target
    for icon in data.get("icons") or []:
        src = icon.get("src") or ""
        if src.startswith("/"):
            icon["src"] = P + src
    return Response(json.dumps(data, ensure_ascii=False),
                    mimetype="application/manifest+json",
                    headers={"Cache-Control": "no-cache"})


@app.get(P + "/sw.js")
def sw():
    return Response((STATIC / "sw.js").read_text(encoding="utf-8"),
                    mimetype="application/javascript",
                    headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": P + "/"})


@app.get(P + "/s/<path:name>")
def static_file(name):
    target = (STATIC / name).resolve()
    if STATIC not in target.parents or not target.is_file():
        abort(404)
    return send_file(target, conditional=True)


@app.get(P + "/healthz")
def healthz():
    return jsonify(ok=True, jobs=len(JOBS))


@app.post(P + "/api/start")
def api_start():
    ip = (request.headers.get("X-Forwarded-For", request.remote_addr or "")).split(",")[0].strip()
    if not rate_ok(ip):
        return jsonify(error="كتير أوي على السيرفر. استنى شوية وجرّب تاني."), 429
    data = request.get_json(silent=True) or {}
    url, why = clean_url(data.get("url"))
    if not url:
        msg = {
            "private": "لينكات تليجرام الخاصة أو المحمية مش هتتحمّل، التحميل للمحتوى العام بس.",
            "blocked": "اللينك ده بيشاور على عنوان داخلي، مش هينفع أفتحه.",
            "dns": "مش قادر أوصل للموقع ده. اتأكد من اللينك وجرّب تاني.",
        }.get(why, "اللينك مش صح. انسخ لينك الفيديو كامل (بيبدأ بـ https) والصقه.")
        return jsonify(error=msg), 400
    with LOCK:
        running = sum(1 for j in JOBS.values() if j["status"] == "working")
    if running >= MAX_CONCURRENT:
        return jsonify(error="السيرفر مشغول بتحميل تاني. استنى دقيقة وجرّب."), 429
    kind = (data.get("kind") or "video").lower()
    if kind not in ("video", "image"):
        kind = "video"
    return jsonify(job=start_job(url, kind))


@app.get(P + "/api/job/<jid>")
def api_job(jid):
    with LOCK:
        job = JOBS.get(jid)
        if not job:
            return jsonify(error="التحميل ده خلص أو اتلغى. ابدأ من الأول."), 404
        out = {"status": job["status"], "percent": job["percent"], "speed": job.get("speed", ""),
               "eta": job.get("eta", ""), "error": job.get("error"),
               "filename": job.get("filename"), "size": job.get("size", 0),
               "kind": job.get("kind", "video"), "count": job.get("count", 0),
               "log": (job.get("log") or "")[-400:] if job["status"] == "error" else ""}
    return jsonify(out)


@app.get(P + "/f/<jid>")
def download_file(jid):
    with LOCK:
        job = JOBS.get(jid)
        if not job or job["status"] != "done":
            abort(404)
        path = Path(job["path"])
        name = job["filename"] or "video.mp4"
        mime = job.get("mimetype") or "video/mp4"
    if not path.is_file():
        abort(404)
    resp = send_file(path, mimetype=mime, as_attachment=True,
                     download_name=name, conditional=True)
    resp.headers["Content-Disposition"] = "attachment; filename*=UTF-8''%s" % quote(name, safe="")
    resp.headers["Cache-Control"] = "no-store"
    threading.Timer(15, lambda: cleanup_job(jid)).start()
    return resp


@app.after_request
def headers(resp):
    resp.headers.setdefault("X-Robots-Tag", "noindex, nofollow, noarchive")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    return resp


@app.get("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /\n", mimetype="text/plain")


threading.Thread(target=reaper, daemon=True).start()

if __name__ == "__main__":
    port = int(os.environ.get("PORT") or os.environ.get("GRADIO_SERVER_PORT") or 7860)
    try:
        from waitress import serve
        serve(app, host="0.0.0.0", port=port, threads=8, channel_timeout=900)
    except ImportError:
        app.run(host="0.0.0.0", port=port, threaded=True)

---
title: Video Saver
emoji: ⬇️
colorFrom: indigo
colorTo: gray
sdk: docker
app_port: 7860
pinned: false
---

# Video Saver

Personal single-user video downloader: paste a link, get an mp4.

- engine: yt-dlp (+ curl_cffi impersonation, ffmpeg for muxing)
- no accounts, no database, no persistence
- every job lives in its own temp folder, deleted right after the file is served or after 30 minutes
- noindex, no listing, no logging of links

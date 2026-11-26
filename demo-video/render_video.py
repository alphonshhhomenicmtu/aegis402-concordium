#!/usr/bin/env python3
"""
Aegis402 — Modular 1080p Demo Video Renderer (Concordium Trusted Agents Hackathon)
Renders a 1920x1080 @ 30fps MP4 walkthrough from docs/screenshots/*.png with
title card, smooth crossfade transitions, step progress indicator, lower-third
narration captions, and 75M CCD Grant roadmap outro card.

Usage:
  python3 demo-video/render_video.py
"""
from __future__ import annotations

import json
from pathlib import Path
import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
SCREENSHOT_DIR = ROOT / "docs" / "screenshots"
OUT_DIR = Path(__file__).resolve().parent
OUT_MP4 = OUT_DIR / "aegis402-demo-1080p.mp4"

WIDTH = 1920
HEIGHT = 1080
FPS = 30

SCENES = [
    {
        "type": "title",
        "duration_s": 4.0,
        "badge": "CONCORDIUM TRUSTED AGENTS HACKATHON",
        "title": "Aegis402 — Cross-Chain Trusted Agent Firewall",
        "subtitle": "CIS-8004 <12802,0> + CIS-8 <12801,0> + Verify & Access ZKP + @x402/concordium + EU AI Act Art. 12",
        "caption": "Autonomous EVM and Solana AI agents upgraded with accountable Concordium identity and sponsored CCD settlement.",
    },
    {
        "type": "screenshot",
        "file": "01-gateway-live-badge.png",
        "duration_s": 7.0,
        "step": "01 / 04 · Live Testnet Badge & CIS-8 Passport",
        "caption": "Live gRPC v2 Testnet consensus + CIS-8004 <12802,0> & CIS-8 <12801,0> verification with Agent Card SHA-256 match.",
    },
    {
        "type": "screenshot",
        "file": "02-x402-zkp-settled.png",
        "duration_s": 8.0,
        "step": "02 / 04 · Verify & Access ZKP + 9-Rule @x402/concordium Settlement",
        "caption": "Zero-PII IdStatementBuilder(minAge>=18) proof + ExactConcordiumScheme 9-rule facilitator trace -> HTTP 200 OK.",
    },
    {
        "type": "screenshot",
        "file": "03-breaker-lab-5-attacks.png",
        "duration_s": 8.0,
        "step": "03 / 04 · Adversarial Breaker Lab (5/5 Fail-Closed)",
        "caption": "Rogue keys, tampered Agent Cards, revoked badges, underage ZKP, and expired x402 payloads are blocked 5/5 with 0 bypasses.",
    },
    {
        "type": "screenshot",
        "file": "04-article12-ledger.png",
        "duration_s": 7.0,
        "step": "04 / 04 · EU AI Act Article 12 Compliance Ledger",
        "caption": "Every ALLOW and DENY decision is SHA-256 sealed under Regulation (EU) 2024/1689 Art. 12 and exportable as JSON.",
    },
    {
        "type": "outro",
        "duration_s": 5.0,
        "badge": "75M CCD CONCORDIUM GRANTS ROADMAP",
        "title": "Ready for Mainnet Deployment & Enterprise Rollout",
        "subtitle": "CIS-8004 <12802,0> · CIS-8 <12801,0> · @x402/concordium · Apache-2.0 Open Source",
        "caption": "Thank you — verify live on Concordium Testnet with `npm test` and `npm run demo:live-testnet`.",
    },
]


def load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = [
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf" if bold else "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
        "/Library/Fonts/Arial.ttf",
    ]
    for path in candidates:
        if Path(path).exists():
            try:
                return ImageFont.truetype(path, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


FONT_BADGE = load_font(22, bold=True)
FONT_TITLE = load_font(54, bold=True)
FONT_SUB = load_font(26, bold=False)
FONT_STEP = load_font(22, bold=True)
FONT_CAPTION = load_font(26, bold=False)


def render_card_frame(badge: str, title: str, subtitle: str, caption: str) -> np.ndarray:
    img = Image.new("RGB", (WIDTH, HEIGHT), (7, 11, 18))
    draw = ImageDraw.Draw(img)

    # Subtle accent border box
    draw.rounded_rectangle([80, 140, WIDTH - 80, HEIGHT - 190], radius=24, fill=(13, 21, 32), outline=(30, 47, 69), width=2)
    draw.rounded_rectangle([140, 210, 140 + len(badge) * 14 + 44, 256], radius=20, fill=(15, 52, 67), outline=(45, 212, 191), width=2)
    draw.text((162, 221), badge, font=FONT_BADGE, fill=(45, 212, 191))

    draw.text((140, 310), title, font=FONT_TITLE, fill=(237, 243, 251))
    draw.text((140, 400), subtitle, font=FONT_SUB, fill=(142, 164, 191))

    # Lower-third caption bar
    draw.rectangle([0, HEIGHT - 120, WIDTH, HEIGHT], fill=(6, 10, 16))
    draw.line([0, HEIGHT - 120, WIDTH, HEIGHT - 120], fill=(56, 189, 248), width=3)
    draw.text((80, HEIGHT - 78), caption, font=FONT_CAPTION, fill=(226, 232, 240))
    return np.array(img)


def render_screenshot_frame(img_path: Path, step: str, caption: str) -> np.ndarray:
    canvas = Image.new("RGB", (WIDTH, HEIGHT), (7, 11, 18))
    shot = Image.open(img_path).convert("RGB")

    # Fit screenshot cleanly inside top 1920x955 area
    avail_w = WIDTH - 64
    avail_h = HEIGHT - 150
    scale = min(avail_w / shot.width, avail_h / shot.height)
    new_w = int(shot.width * scale)
    new_h = int(shot.height * scale)
    resized = shot.resize((new_w, new_h), Image.Resampling.LANCZOS)
    x_off = (WIDTH - new_w) // 2
    y_off = 20 + (avail_h - new_h) // 2
    canvas.paste(resized, (x_off, y_off))

    draw = ImageDraw.Draw(canvas)
    # Lower-third bar
    draw.rectangle([0, HEIGHT - 122, WIDTH, HEIGHT], fill=(8, 13, 21))
    draw.line([0, HEIGHT - 122, WIDTH, HEIGHT - 122], fill=(45, 212, 191), width=3)
    draw.text((56, HEIGHT - 104), step, font=FONT_STEP, fill=(45, 212, 191))
    draw.text((56, HEIGHT - 64), caption, font=FONT_CAPTION, fill=(237, 243, 251))
    return np.array(canvas)


def build_scene_frame(scene: dict) -> np.ndarray:
    if scene["type"] in ("title", "outro"):
        return render_card_frame(scene["badge"], scene["title"], scene["subtitle"], scene["caption"])
    return render_screenshot_frame(SCREENSHOT_DIR / scene["file"], scene["step"], scene["caption"])


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    frames = [build_scene_frame(s) for s in SCENES]
    durations = [int(round(s["duration_s"] * FPS)) for s in SCENES]

    fourcc = cv2.VideoWriter_fourcc(*"mp4v")
    writer = cv2.VideoWriter(str(OUT_MP4), fourcc, FPS, (WIDTH, HEIGHT))
    if not writer.isOpened():
        raise RuntimeError(f"Failed to open VideoWriter for {OUT_MP4}")

    fade_frames = 12
    total_frames = 0

    for idx, (frame_rgb, n_frames) in enumerate(zip(frames, durations)):
        frame_bgr = cv2.cvtColor(frame_rgb, cv2.COLOR_RGB2BGR)
        next_bgr = cv2.cvtColor(frames[idx + 1], cv2.COLOR_RGB2BGR) if idx + 1 < len(frames) else None

        hold = n_frames - (fade_frames if next_bgr is not None else 0)
        for _ in range(max(1, hold)):
            writer.write(frame_bgr)
            total_frames += 1

        if next_bgr is not None:
            for f in range(fade_frames):
                alpha = (f + 1) / (fade_frames + 1)
                blended = cv2.addWeighted(frame_bgr, 1.0 - alpha, next_bgr, alpha, 0)
                writer.write(blended)
                total_frames += 1

    writer.release()
    manifest = {
        "output": str(OUT_MP4),
        "resolution": f"{WIDTH}x{HEIGHT}",
        "fps": FPS,
        "totalFrames": total_frames,
        "durationSeconds": round(total_frames / FPS, 2),
        "scenes": len(SCENES),
    }
    (OUT_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()

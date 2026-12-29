"""Build docs/demo.gif: the offline demo, step by step, then the same changes in a real Okta org.

Run:  python -m pip install pillow      (only this script needs it)
      python demo/make_demo_gif.py

The terminal frames are drawn from the real output of each command (the same scenes as
demo/make_screenshots.py, run fresh). The last frames are the Okta console screenshots in
docs/screenshots/ (fake users only, client IP already blacked out). Nothing is typed in by hand.
"""

from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_screenshots import BAR, BG, DIM, ROOT, color_of, offline_scenes, wrap  # noqa: E402

import make_screenshots  # noqa: E402

OUT = ROOT / "docs" / "demo.gif"
SHOTS = ROOT / "docs" / "screenshots"
W, H = 1280, 800
PAD, BAR_H, FONT_SIZE, LINE_H = 22, 38, 15, 21

MONO_FONTS = ["/System/Library/Fonts/Menlo.ttc", "/System/Library/Fonts/SFNSMono.ttf",
              "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", "C:/Windows/Fonts/consola.ttf"]
SANS_FONTS = ["/System/Library/Fonts/Helvetica.ttc", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
              "C:/Windows/Fonts/segoeui.ttf"]

# Which steps go in the GIF, in order.
STEPS = ["01-jml-dry-run", "02-jml-apply-audit", "03-jml-rerun-idempotent",
         "okta-01-people.png", "okta-03-system-log-jml-changes.png",
         "04-access-review", "05-detections"]
HOLD_MS = 8000   # how long each finished screen stays up
TYPED_MS = 1500  # the "command typed, no output yet" frame before each terminal screen
OKTA_TITLES = {
    "okta-01-people.png": "Live Okta trial org: the users JML created, and the two leavers deactivated",
    "okta-03-system-log-jml-changes.png": "Live Okta trial org: the System Log shows the service app making the changes",
}


def font(candidates: list[str], size: int) -> ImageFont.FreeTypeFont:
    for path in candidates:
        if Path(path).exists():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default(size)


MONO, SANS = font(MONO_FONTS, FONT_SIZE), font(SANS_FONTS, 14)


def window(title: str, step: int, total: int, dark: bool = True) -> tuple[Image.Image, ImageDraw.ImageDraw]:
    img = Image.new("RGB", (W, H), BG if dark else "#f4f5f7")
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, W, BAR_H], fill=BAR)
    for i, colour in enumerate(("#f38ba8", "#f9e2af", "#a6e3a1")):
        cx, cy = 22 + i * 22, BAR_H // 2
        draw.ellipse([cx - 7, cy - 7, cx + 7, cy + 7], fill=colour)
    label = f"Step {step}/{total}  ·  {title}"
    draw.text((W // 2, BAR_H // 2), label, font=SANS, fill="#bac2de", anchor="mm")
    return img, draw


def terminal_frames(title: str, command: str, lines: list[str], step: int, total: int):
    char_w = MONO.getlength("M")
    make_screenshots.WRAP = int((W - 2 * PAD) / char_w) - 1
    body = wrap([f"$ {command}", *lines])
    max_lines = (H - BAR_H - 2 * PAD) // LINE_H
    if len(body) > max_lines:
        body = body[: max_lines - 1] + ["..."]

    def draw_lines(upto: int, cursor: bool) -> Image.Image:
        img, draw = window(title, step, total)
        for i, line in enumerate(body[:upto]):
            draw.text((PAD, BAR_H + PAD + i * LINE_H), line, font=MONO, fill=color_of(line))
        if cursor:
            x = PAD + MONO.getlength(body[0]) + 4
            draw.rectangle([x, BAR_H + PAD + 2, x + char_w, BAR_H + PAD + LINE_H - 2], fill="#cdd6f4")
        return img

    return [draw_lines(1, cursor=True), draw_lines(len(body), cursor=False)]


def okta_frame(name: str, step: int, total: int) -> Image.Image:
    img, _ = window(OKTA_TITLES[name], step, total, dark=False)
    shot = Image.open(SHOTS / name).convert("RGB")
    box_w, box_h = W - 2 * PAD, H - BAR_H - 2 * PAD
    scale = min(box_w / shot.width, box_h / shot.height, 1.3)
    shot = shot.resize((int(shot.width * scale), int(shot.height * scale)), Image.LANCZOS)
    img.paste(shot, ((W - shot.width) // 2, BAR_H + PAD + (box_h - shot.height) // 2))
    return img


def main() -> None:
    scenes = {name: (title, command, lines) for name, title, command, lines in offline_scenes()}
    frames: list[Image.Image] = []
    durations: list[int] = []
    total = len(STEPS)
    for step, name in enumerate(STEPS, start=1):
        if name.endswith(".png"):
            frames.append(okta_frame(name, step, total))
            durations.append(HOLD_MS)
        else:
            typed, full = terminal_frames(*scenes[name], step, total)
            frames += [typed, full]
            durations += [TYPED_MS, HOLD_MS]

    # One shared palette keeps colours stable between frames and the file small.
    palette_src = Image.new("RGB", (W, H * len(frames)))
    for i, frame in enumerate(frames):
        palette_src.paste(frame, (0, H * i))
    palette = palette_src.quantize(colors=128, method=Image.Quantize.MEDIANCUT)
    gif_frames = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
    gif_frames[0].save(OUT, save_all=True, append_images=gif_frames[1:], duration=durations,
                       loop=0, optimize=True, disposal=1)
    print(f"wrote {OUT.relative_to(ROOT).as_posix()}: {len(frames)} frames, "
          f"{sum(durations) / 1000:.0f}s, {OUT.stat().st_size / 1_048_576:.1f} MB")


if __name__ == "__main__":
    main()

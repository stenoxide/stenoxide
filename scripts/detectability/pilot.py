#!/usr/bin/env python3
"""Detectability pilot: cover/stego pairs from never-compressed photographs.

Three steps, each resumable:

    pilot.py fetch   --work DIR [--insecure]
    pilot.py run     --work DIR --stenoxide BIN --aletheia DIR
    pilot.py report  --work DIR

Nothing this script downloads or produces belongs in the repository: the
photographs are ALASKA#2 RAW files (CC BY-NC-ND) and the detectors are
Aletheia's trained models.
"""

import argparse
import csv
import io
import json
import os
import pty
import re
import shutil
import ssl
import sys
import urllib.request
import zipfile
import zlib
from pathlib import Path

import numpy as np

BASE_URL = "https://alaska.utt.fr/"
PAIRS = 50
SIDE = 2000
# About 94 % of what a 2000x2000 container admits, incompressible.
PAYLOAD_BYTES = 8000
HILL_RATES = (0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.4)
LSB_RATE = 0.1
SEED = 20261224
# The first network learnt from RAW files; the other two from decoded JPEGs.
NETWORKS = (
    "effnetb0-A-alaska-hill",
    "effnetb0-A-alaska2-hill",
    "effnetb0-A-alaska2-lsbm",
)
DETECTORS = ("nn_hill_v1", "nn_hill", "nn_lsbm", "ws", "rs", "spa")
PASSWORD = "detectability-pilot"


def open_url(url, insecure):
    """Opens `url`, verifying the certificate unless told not to."""
    context = ssl._create_unverified_context() if insecure else None
    return urllib.request.urlopen(url, timeout=600, context=context)


def candidates(work, insecure):
    """Deterministic choice of RAW files: every camera model in turn."""
    listing = open_url(BASE_URL + "ALASKAv2Base_by_DSC.txt", insecure).read().decode()
    archive = open_url(BASE_URL + "ALASKA_v2_RAWs_scripts.zip", insecure).read()
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        names = z.read("Download_script/list_RAWs_ALASKA_v2.txt").decode().split()
    by_index = {int(n.split(".")[0]): n for n in names}

    blocks = []
    for line in listing.splitlines():
        match = re.match(r"\s*\d+ :: (\d+) --> (\d+)\s+\./(\S+)", line)
        if match and not re.search("FLATS|TEXTURES|Mono", match[3]):
            blocks.append((int(match[1]), int(match[2]), match[3]))

    chosen = []
    for fraction in (0.5, 0.25, 0.75):
        for first, last, camera in blocks:
            name = by_index.get(first + int((last - first) * fraction), "")
            if name.lower().endswith((".dng", ".nef", ".cr2", ".arw", ".rw2", ".pef")):
                chosen.append((camera, name))
    return chosen


def fetch(args):
    """Downloads the first `args.count` candidates and records them."""
    raw = args.work / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    manifest = []
    for camera, name in candidates(args.work, args.insecure)[: args.count]:
        path = raw / name
        if not path.exists():
            partial = path.with_suffix(path.suffix + ".partial")
            with open_url(BASE_URL + "DATASETS/ALASKA_v2_RAWs/" + name, args.insecure) as r:
                with open(partial, "wb") as f:
                    shutil.copyfileobj(r, f)
                expected = int(r.headers["Content-Length"])
            if partial.stat().st_size != expected:
                sys.exit(f"truncated download: {name}")
            partial.rename(path)
        manifest.append({"camera": camera, "name": name, "bytes": path.stat().st_size})
    (args.work / "manifest.json").write_text(json.dumps(manifest, indent=1))
    total = sum(entry["bytes"] for entry in manifest)
    print(f"{len(manifest)} files, {total / 1e9:.2f} GB")


def develop(raw_path):
    """Camera white balance and BT.709 gamma, as `dcraw -w -T`; centre crop."""
    import rawpy

    with rawpy.imread(str(raw_path)) as raw:
        rgb = raw.postprocess(use_camera_wb=True, output_bps=8)
    height, width = rgb.shape[:2]
    if height < SIDE or width < SIDE:
        return None
    top, left = (height - SIDE) // 2, (width - SIDE) // 2
    return rgb[top : top + SIDE, left : left + SIDE, :3].copy()


def stenoxide_embed(binary, cover, stego, payload):
    """Runs the real CLI, answering its password prompt on a terminal."""
    pid, terminal = pty.fork()
    if pid == 0:
        os.execv(
            binary,
            [binary, "embed", "-i", str(cover), "-o", str(stego), "-p", str(payload), "-f"],
        )
    output = b""
    answered = 0
    while True:
        try:
            chunk = os.read(terminal, 4096)
        except OSError:
            break
        if not chunk:
            break
        output += chunk
        prompts = output.lower().count(b"password:")
        while answered < prompts:
            os.write(terminal, PASSWORD.encode() + b"\n")
            answered += 1
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    return status, output.decode(errors="replace")


def hill_costs(channel):
    """HILL as published: KB residual, 3x3 and 15x15 averaging filters."""
    from scipy import ndimage

    kb = np.array([[-1, 2, -1], [2, -4, 2], [-1, 2, -1]], dtype=float)
    residual = ndimage.convolve(channel.astype(float), kb, mode="reflect")
    smoothed = ndimage.uniform_filter(np.abs(residual), 3, mode="reflect")
    cost = ndimage.uniform_filter(1.0 / (smoothed + 1e-10), 15, mode="reflect")
    return np.minimum(cost, 1e10)


def change_probabilities(scale, up, down):
    """Probabilities of +1 and -1 under the Gibbs distribution at `scale`."""
    a, b = np.exp(-scale * up), np.exp(-scale * down)
    total = 1.0 + a + b
    return a / total, b / total


def rate_at(scale, up, down):
    """Mean ternary entropy, in bits per sample, at `scale`."""
    p, m = change_probabilities(scale, up, down)
    parts = (p, m, 1.0 - p - m)
    return -sum(np.mean(q * np.log2(np.maximum(q, 1e-300))) for q in parts)


def simulate_hill(cover, costs, rate, rng):
    """Optimal ternary embedding simulator, `rate` bits per pixel per channel."""
    stego = cover.astype(np.int16)
    for c, cost in enumerate(costs):
        up = np.where(cover[:, :, c] == 255, 1e10, cost)
        down = np.where(cover[:, :, c] == 0, 1e10, cost)
        # The scale is solved on one sample in seventeen: the rate is a mean.
        some_up, some_down = up.ravel()[::17], down.ravel()[::17]
        low, high = 0.0, 1.0
        while rate_at(high, some_up, some_down) > rate:
            low, high = high, high * 2
        for _ in range(30):
            middle = (low + high) / 2
            above = rate_at(middle, some_up, some_down) > rate
            low, high = (middle, high) if above else (low, middle)
        p, m = change_probabilities(high, up, down)
        draw = rng.random(cost.shape)
        stego[:, :, c] += (draw < p).astype(np.int16)
        stego[:, :, c] -= ((draw >= p) & (draw < p + m)).astype(np.int16)
    return stego.astype(np.uint8)


def simulate_lsb_replacement(cover, rate, rng):
    """Naive control: random bits over the low bit of randomly chosen samples."""
    chosen = rng.random(cover.shape) < rate
    bits = rng.integers(0, 2, cover.shape, dtype=np.uint8)
    return np.where(chosen, (cover & 0xFE) | bits, cover).astype(np.uint8)


def load_detectors(aletheia, threads):
    """Aletheia's classical estimators and two of its trained networks."""
    sys.path.insert(0, str(aletheia))
    import tensorflow as tf

    tf.config.threading.set_intra_op_parallelism_threads(threads)
    tf.config.threading.set_inter_op_parallelism_threads(1)
    from aletheialib import attacks, models

    networks = []
    for name in NETWORKS:
        network = models.NN("effnetb0", inference=True)
        models.load_model(network, name)
        networks.append(network)
    return attacks, networks


def score(attacks, networks, path, pixels):
    """Every detector's output for one image; the estimators see red only."""
    values = [float(n.predict([str(path)], 16, verbose=0)[0]) for n in networks]
    red = pixels[:, :, 0]
    values.append(float(attacks.ws_image(red)))
    values.append(float(np.real(attacks.rs_image(red))))
    values.append(float(np.real(attacks.spa_image(red))))
    return values


def run(args):
    """Develops, embeds and scores, appending one row per image and variant."""
    from PIL import Image

    manifest = json.loads((args.work / "manifest.json").read_text())
    covers, scratch = args.work / "covers", args.work / "scratch"
    covers.mkdir(exist_ok=True)
    scratch.mkdir(exist_ok=True)
    results = args.work / "scores.csv"
    header = ["image", "camera", "variant", "status", "changed", "changed_red", *DETECTORS]
    done = set()
    if results.exists():
        with open(results) as f:
            done = {(r["image"], r["variant"]) for r in csv.DictReader(f)}
    else:
        results.write_text(",".join(header) + "\n")

    attacks, networks = load_detectors(args.aletheia, args.threads)
    variants = ["cover", "stenoxide", *[f"hill-{r}" for r in HILL_RATES], f"lsbr-{LSB_RATE}"]
    usable = 0
    for number, entry in enumerate(manifest):
        if usable == args.pairs:
            break
        name = entry["name"]
        if (name, "rejected") in done:
            continue
        if all((name, v) in done for v in variants):
            usable += 1
            continue

        def record(variant, status, changed="", changed_red="", values=()):
            with open(results, "a", newline="") as f:
                row = [name, entry["camera"], variant, status, changed, changed_red, *values]
                csv.writer(f).writerow(row)

        pixels = develop(args.work / "raw" / name)
        if pixels is None:
            record("rejected", "smaller than 2000x2000 once developed")
            continue
        cover_path = covers / f"{Path(name).stem}.png"
        Image.fromarray(pixels).save(cover_path)

        rng = np.random.default_rng([SEED, number])
        payload = scratch / "payload.bin"
        payload.write_bytes(rng.bytes(PAYLOAD_BYTES))
        stego_path = scratch / "stenoxide.png"
        status, output = stenoxide_embed(str(args.stenoxide), cover_path, stego_path, payload)
        if status != 0:
            lines = [line.strip() for line in output.splitlines() if line.strip()]
            reason = " ".join(line for line in lines if "assword" not in line) or str(status)
            record("rejected", reason)
            print(f"{name}: rejected: {reason}", flush=True)
            continue

        costs = [hill_costs(pixels[:, :, c]) for c in range(3)]
        for variant in variants:
            if (name, variant) in done:
                continue
            if variant == "cover":
                path, image = cover_path, pixels
            elif variant == "stenoxide":
                path, image = stego_path, np.array(Image.open(stego_path).convert("RGB"))
            else:
                kind, rate = variant.split("-")
                # One stream per variant, so that a resumed run draws the same.
                rng = np.random.default_rng([SEED, number, zlib.crc32(variant.encode())])
                if kind == "hill":
                    image = simulate_hill(pixels, costs, float(rate), rng)
                else:
                    image = simulate_lsb_replacement(pixels, float(rate), rng)
                path = scratch / f"{variant}.png"
                Image.fromarray(image).save(path, compress_level=1)
            difference = image != pixels
            record(
                variant,
                "ok",
                int(difference.sum()),
                int(difference[:, :, 0].sum()),
                score(attacks, networks, path, image),
            )
        usable += 1
        print(f"pair {usable}/{args.pairs}: {name}", flush=True)
    print(f"{usable} usable pairs")


def auc(negative, positive, source=None):
    """Area under the ROC curve, ties counted as half.

    A cover is never compared with its own stego image: the adversary sees one
    file, not both, and with few pairs those matched comparisons alone lift a
    detector that cannot tell photographs apart above one half. `source` names
    the photograph behind each score, which a bootstrap resample repeats.
    """
    if source is None:
        source = np.arange(len(negative))
    difference = (positive[:, None] - negative[None, :])[source[:, None] != source[None, :]]
    return float((difference > 0).mean() + 0.5 * (difference == 0).mean())


def error_probability(negative, positive):
    """Smallest mean of false alarm and missed detection over all thresholds."""
    thresholds = np.concatenate(([-np.inf], np.unique(np.concatenate((negative, positive)))))
    false_alarm = (negative[:, None] > thresholds).mean(axis=0)
    missed = (positive[:, None] <= thresholds).mean(axis=0)
    return float(((false_alarm + missed) / 2).min())


def report(args):
    """AUC and error probability with paired bootstrap 95 % intervals."""
    with open(args.work / "scores.csv") as f:
        rows = list(csv.DictReader(f))
    table = {}
    for row in rows:
        if row["status"] == "ok":
            table.setdefault(row["variant"], {})[row["image"]] = row
    rejected = [r for r in rows if r["variant"] == "rejected"]
    images = sorted(set.intersection(*(set(v) for v in table.values())))
    rng = np.random.default_rng(SEED)
    resamples = rng.integers(0, len(images), (2000, len(images)))
    print(f"pairs: {len(images)}; rejected containers: {len(rejected)}")
    for row in rejected:
        print(f"  {row['image']} ({row['camera']}): {row['status']}")
    print("\n| variant | changed samples (mean) | detector | AUC [95 %] | PE [95 %] |")
    print("|---|---|---|---|---|")
    for variant in table:
        if variant == "cover":
            continue
        changed = np.mean([int(table[variant][i]["changed"]) for i in images])
        for detector in DETECTORS:
            negative = np.array([float(table["cover"][i][detector]) for i in images])
            positive = np.array([float(table[variant][i][detector]) for i in images])
            estimates = (
                (auc(negative, positive), [auc(negative[s], positive[s], s) for s in resamples]),
                (
                    error_probability(negative, positive),
                    [error_probability(negative[s], positive[s]) for s in resamples],
                ),
            )
            cells = []
            for value, samples in estimates:
                low, high = np.percentile(samples, [2.5, 97.5])
                cells.append(f"{value:.3f} [{low:.3f}, {high:.3f}]")
            print(f"| {variant} | {changed:.0f} | {detector} | {cells[0]} | {cells[1]} |")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("fetch", "run", "report"):
        sub = commands.add_parser(command)
        sub.add_argument("--work", type=Path, required=True)
        if command == "fetch":
            sub.add_argument("--count", type=int, default=PAIRS)
            sub.add_argument(
                "--insecure",
                action="store_true",
                help="skip TLS certificate verification",
            )
        if command == "run":
            sub.add_argument("--stenoxide", type=Path, required=True)
            sub.add_argument("--aletheia", type=Path, required=True)
            sub.add_argument("--threads", type=int, default=4)
            sub.add_argument("--pairs", type=int, default=PAIRS, help="stop at this many")
    args = parser.parse_args()
    {"fetch": fetch, "run": run, "report": report}[args.command](args)


if __name__ == "__main__":
    main()

"""Times builds of the CLI, interleaved. usage: compare.py OUT_JSON NAME=PATH...

The first build is the baseline of the ratios.
"""
import json, os, pty, shutil, statistics, sys, tempfile, time

bins = {name: os.path.realpath(path) for name, path in (a.split("=", 1) for a in sys.argv[2:])}
baseline = next(iter(bins))
REPETITIONS = 16
work = tempfile.mkdtemp()


def run(build, *args):
    start = time.monotonic()
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(bins[build], [bins[build], *args])
    out, answered = b"", 0
    while True:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
        while out.count(b"Password: ") > answered:
            os.write(fd, b"correct horse battery staple 42\n")
            answered += 1
    _, status, usage = os.wait4(pid, 0)
    wall = time.monotonic() - start
    os.close(fd)
    if os.waitstatus_to_exitcode(status):
        sys.exit(f"{build} {args[0]} failed: {out.decode(errors='replace')[-500:]}")
    return {"wall": wall, "cpu": usage.ru_utime + usage.ru_stime, "rss_kib": usage.ru_maxrss}


secret = os.path.join(work, "secret.txt")
with open(secret, "w") as handle:
    handle.write("benchmark payload\n" * 8)

# One cover and one stego image shared by both builds, so that embed, extract
# and scan do the same work in each.
cover = os.path.join(work, "cover.png")
stego = os.path.join(work, "stego.png")
run(baseline, "generate", "-o", cover, "-p", secret)
run(baseline, "embed", "-i", cover, "-o", stego, "-p", secret)
library = os.path.join(work, "library")
os.mkdir(library)
for index in range(16):
    shutil.copy(cover, os.path.join(library, f"{index}.png"))

operations = {
    "generate": ["generate", "-o", os.path.join(work, "generated.png"), "-p", secret, "-f"],
    "embed": ["embed", "-i", cover, "-o", os.path.join(work, "embedded.png"), "-p", secret, "-f"],
    "extract": ["extract", "-i", stego, "-o", os.path.join(work, "got.txt"), "-f"],
    "scan": ["scan", library, "--json"],
}
samples = []
for repetition in range(REPETITIONS):
    shift = repetition % len(bins)
    order = list(bins)[shift:] + list(bins)[:shift]
    for operation, args in operations.items():
        for build in order:
            samples.append({"operation": operation, "build": build, "repetition": repetition,
                            **run(build, *args)})
        print(repetition, operation, flush=True)

with open(sys.argv[1], "w") as handle:
    json.dump({"cpus": os.cpu_count(), "samples": samples}, handle, indent=1)

print(f"cpus={os.cpu_count()} n={REPETITIONS}")
for operation in operations:
    row = {}
    for build in bins:
        mine = [s for s in samples if s["operation"] == operation and s["build"] == build]
        row[build] = {key: statistics.median(s[key] for s in mine) for key in ("wall", "cpu", "rss_kib")}
        row[build]["min"] = min(s["wall"] for s in mine)
        row[build]["max"] = max(s["wall"] for s in mine)
    for build, v in row.items():
        print(f"RESULT {operation:8} {build:14} {v['wall']:.3f}s [{v['min']:.3f}-{v['max']:.3f}] "
              f"cpu={v['cpu']:.3f}s rss={int(v['rss_kib']) // 1024}MiB "
              f"ratio={v['wall'] / row[baseline]['wall']:.3f}")

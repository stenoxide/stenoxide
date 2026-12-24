"""Times two builds of the CLI, interleaved. usage: compare.py GNU MUSL OUT_JSON"""
import json, os, pty, shutil, statistics, sys, tempfile, time

bins = {"gnu": os.path.realpath(sys.argv[1]), "musl": os.path.realpath(sys.argv[2])}
REPETITIONS = 10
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
run("gnu", "generate", "-o", cover, "-p", secret)
run("gnu", "embed", "-i", cover, "-o", stego, "-p", secret)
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
    order = ["gnu", "musl"] if repetition % 2 == 0 else ["musl", "gnu"]
    for operation, args in operations.items():
        for build in order:
            samples.append({"operation": operation, "build": build, "repetition": repetition,
                            **run(build, *args)})
        print(repetition, operation, flush=True)

with open(sys.argv[3], "w") as handle:
    json.dump({"cpus": os.cpu_count(), "samples": samples}, handle, indent=1)

print(f"cpus={os.cpu_count()} n={REPETITIONS}")
for operation in operations:
    row = {}
    for build in bins:
        mine = [s for s in samples if s["operation"] == operation and s["build"] == build]
        row[build] = {key: statistics.median(s[key] for s in mine) for key in ("wall", "cpu", "rss_kib")}
        row[build]["min"] = min(s["wall"] for s in mine)
        row[build]["max"] = max(s["wall"] for s in mine)
    print(f"RESULT {operation:8} " + " ".join(
        f"{b}: {v['wall']:.3f}s [{v['min']:.3f}-{v['max']:.3f}] cpu={v['cpu']:.3f}s rss={v['rss_kib'] // 1024}MiB"
        for b, v in row.items()) + f" ratio={row['musl']['wall'] / row['gnu']['wall']:.3f}")

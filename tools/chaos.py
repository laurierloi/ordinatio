#!/usr/bin/env python3
"""Works on three machines with one remote while things go wrong, and checks that nothing is lost.

    cargo build --release -p ordinatio-cli
    tools/chaos.py [--seconds 45] [--seed <n>] [<mode> ...]

Modes:
    kill    `ord sync` is killed at a random moment, with or without its `rclone`
    flaky   `rclone` fails before, in the middle of, or after its work
    both    the two together
    twin    several `ord sync` run at once, also on one machine
    live    someone saves files all the time while `ord sync` runs

At the end the machines and the remote must agree, `ord fsck` must find no problem, and every
word that was ever saved must be in some stored version. Otherwise the folder of the run is
kept, with a log. Needs a real `rclone`; the remote is a folder of this computer. The timing
differs between runs, so a seed repeats what is done, but not exactly when.
"""
import argparse, collections, json, os, random, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
CONFIG = os.path.join(REPO, "examples", "scriptorium-personal")
MODES = ["kill", "flaky", "both", "twin", "live"]
MACHINES = "abc"


def flaky_rclone(args):
    """Stands in for `rclone`. Now and then it fails, like a bad connection."""
    real, r = os.environ["CHAOS_RCLONE"], random.SystemRandom()
    if r.random() >= float(os.environ["CHAOS_FAILURES"]):
        os.execv(real, [real, *args])
    how = r.choice(["before", "after", "part", "part"])
    if how == "part" and args[0] in ("copy", "delete"):
        # Only some of the files arrive.
        i = args.index("--files-from-raw") + 1
        with open(args[i]) as f:
            some = [line for line in f if r.random() < 0.5]
        if some:
            names = f"{args[i]}.part{os.getpid()}"
            with open(names, "w") as f:
                f.writelines(some)
            subprocess.run([real, *args[:i], names, *args[i + 1 :]])
    elif how != "before":
        subprocess.run([real, *args], stdout=subprocess.DEVNULL)
    print("simulated: the connection was lost", file=sys.stderr)
    return 1


def read(path):
    with open(path, "rb") as f:
        return f.read().decode("utf-8", "replace")


def files(root):
    """Visible documents, without the notes that `ord` generates."""
    out = {}
    for folder, _, names in os.walk(root):
        for n in names:
            path = os.path.join(folder, n)
            rel = os.path.relpath(path, root)
            if ".conflict." in rel or rel.startswith("_errors") or n.startswith(("_", ".ord-")):
                continue
            try:
                out[rel] = read(path)
            except FileNotFoundError:
                pass
    return out


class Run:
    def __init__(self, mode, seed, seconds):
        self.mode, self.seed, self.seconds = mode, seed, seconds
        self.r = random.Random(f"{mode}{seed}")
        self.dir = tempfile.mkdtemp(prefix=f"ord-chaos-{mode}-{seed}-")
        self.cloud = os.path.join(self.dir, "cloud")
        os.mkdir(self.cloud)
        self.log = open(os.path.join(self.dir, "log"), "w")
        self.words, self.count, self.problems = [], collections.Counter(), []

    def note(self, *what):
        print(*what, file=self.log, flush=True)

    def root(self, pc):
        return os.path.join(self.dir, pc, "files")

    def start(self, pc, args, failures=0.0):
        env = dict(os.environ, ORDINATIO_DATA=os.path.join(self.dir, "data-" + pc))
        env.pop("ORD_CTX", None)
        env.update(ORD_RCLONE=os.path.abspath(__file__), CHAOS_RCLONE=RCLONE, CHAOS_FAILURES=str(failures))
        return subprocess.Popen([ORD, *args, "--json"], cwd=self.dir, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)

    def finish(self, p, what):
        try:
            out, err = p.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.communicate()
            self.problems.append(f"{what} hangs")
            return None, ""
        if "panicked" in err or p.returncode < 0:
            self.problems.append(f"{what} crashed: {err[-500:]}")
        self.note(what, p.returncode, out[:800], err[:300])
        return p.returncode, out

    def ord(self, pc, *args, failures=0.0):
        return self.finish(self.start(pc, list(args), failures), f"{pc}: ord {' '.join(args)}")

    def notes(self, root):
        return sorted(k for k in files(root) if k.startswith("work" + os.sep) and k.endswith(".md") and "conflicted copy" not in k)

    def edit(self, root):
        """Adds a word that must never get lost, in one step, as most editors save."""
        word = f"word{self.seed}x{len(self.words)}"
        old = self.notes(root)
        if old and self.r.random() < 0.6:
            path = os.path.join(root, self.r.choice(old))
            try:
                text = read(path)
            except FileNotFoundError:
                return
        else:
            path, text = os.path.join(root, "work", f"n{self.r.randrange(6)}.md"), ""
            if os.path.exists(path):
                return
        os.makedirs(os.path.dirname(path), exist_ok=True)
        new = os.path.join(self.dir, "new")
        with open(new, "w") as f:
            f.write(f"{text}{word}\n")
        os.replace(new, path)
        self.words.append(word)
        self.note("edit", path, word)

    def step(self, saved):
        r = self.r
        pc, x = r.choice(MACHINES), r.random()
        root = self.root(pc)
        if x < 0.45:
            self.edit(root)
            saved.discard(pc)
        elif x < 0.52 and self.mode != "live":
            self.edit(os.path.join(self.cloud, "files"))
        elif x < 0.64 and (old := self.notes(root)):
            path = os.path.join(root, r.choice(old))
            to = os.path.join(root, "work", f"d{r.randrange(2)}", f"n{r.randrange(6)}.md")
            if x < 0.60 and not os.path.exists(to):
                os.makedirs(os.path.dirname(to), exist_ok=True)
                os.rename(path, to)
                self.note("move", path, to)
                saved.discard(pc)
            elif x >= 0.60 and pc in saved:
                # Only what was stored may be deleted without losing a word.
                os.remove(path)
                self.note("delete", path)
                saved.discard(pc)
        args = ["sync"] + (["--local"] if r.random() < 0.35 else [])
        failures = 0.15 if self.mode in ("flaky", "both") else 0.0
        if self.mode in ("kill", "both") and r.random() < 0.55:
            p = self.start(pc, args, failures)
            time.sleep(r.random() * (0.05 if "--local" in args else 0.9))
            if p.poll() is None:
                # Sometimes only `ord` dies, and its `rclone` goes on alone.
                whole = r.random() < 0.7
                (os.killpg if whole else os.kill)(p.pid, signal.SIGKILL)
                self.count["killed"] += 1
                self.note("kill", pc, args, whole)
            p.communicate()
        elif self.mode == "twin":
            who = [pc, pc, r.choice(MACHINES)]
            for q, p in [(q, self.start(q, args)) for q in who]:
                self.finish(p, f"{q}: {args}")
            self.count["at once"] += 3
        elif self.mode == "live":
            p = self.start(pc, args)
            while p.poll() is None:
                self.edit(root)
                self.count["saved during a sync"] += 1
                time.sleep(r.random() * 0.03)
            self.finish(p, f"{pc}: {args}")
        else:
            code, out = self.ord(pc, *args, failures=failures)
            self.count["failed" if code else "worked"] += 1
            if code == 0 and not json.loads(out).get("errors"):
                saved.add(pc)

    def check(self):
        for _ in range(8):
            for pc in MACHINES:
                self.ord(pc, "sync", "--confirm-deletes")
        first = files(self.root("a"))
        places = {pc: self.root(pc) for pc in MACHINES} | {"the remote": os.path.join(self.cloud, "files")}
        for name, root in places.items():
            here = files(root)
            if here != first:
                self.problems.append(f"{name} differs from a in {sorted(k for k in here.keys() | first.keys() if here.get(k) != first.get(k))[:5]}")
        for pc in MACHINES:
            code, out = self.ord(pc, "fsck")
            if code != 0:
                self.problems.append(f"ord fsck on {pc}: {out[:500]}")
        stored = set()
        for folder, _, names in os.walk(os.path.join(self.dir, "a", ".ordinatio", "objects")):
            for n in names:
                stored.update(read(os.path.join(folder, n)).split("\n"))
        lost = [w for w in self.words if w not in stored]
        if lost:
            self.problems.append(f"{len(lost)} of {len(self.words)} words are lost: {lost[:5]}")
        if len(self.words) < 5:
            self.problems.append("too little happened to say anything")

    def go(self):
        for pc in MACHINES:
            code, out = self.ord(pc, "init", pc, "--config", CONFIG, "--as", "user:me", "--machine", pc, "--remote", self.cloud)
            if code != 0:
                sys.exit(f"ord init failed: {out}")
        saved, end = set(), time.time() + self.seconds
        while time.time() < end:
            self.step(saved)
        time.sleep(1)  # An `rclone` that was left alone may still be at work.
        self.check()
        print(f"{self.mode} {self.seed}: {len(self.words)} edits, {dict(self.count)}: {self.problems or 'fine'}", flush=True)
        self.log.close()
        if self.problems:
            print(f"  kept in {self.dir}", flush=True)
        else:
            shutil.rmtree(self.dir)
        return not self.problems


if __name__ == "__main__":
    if "CHAOS_FAILURES" in os.environ:
        sys.exit(flaky_rclone(sys.argv[1:]))
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("modes", nargs="*", metavar="mode")
    a.add_argument("--seconds", type=float, default=45, help="how long each run lasts, without the check at its end")
    a.add_argument("--seed", type=int, default=random.randrange(1_000_000))
    a.add_argument("--ord", default=os.path.join(REPO, "target", "release", "ord"))
    a = a.parse_args()
    if wrong := set(a.modes) - set(MODES):
        sys.exit(f"unknown mode: {', '.join(wrong)}")
    ORD, RCLONE = os.path.abspath(a.ord), shutil.which("rclone")
    if not RCLONE or not os.path.exists(ORD):
        sys.exit("rclone is not installed" if not RCLONE else f"{ORD} is missing: cargo build --release -p ordinatio-cli")
    # More at once would only make each of them slower.
    with ThreadPoolExecutor(max_workers=max(1, (os.cpu_count() or 2) - 1)) as pool:
        ok = list(pool.map(lambda m: Run(m, a.seed, a.seconds).go(), a.modes or MODES))
    sys.exit(0 if all(ok) else 1)

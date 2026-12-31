"""Everything unfold knows about archives: it asks the 7-Zip command line tool."""
import os
import shutil
import subprocess
import tempfile
from gettext import ngettext

from unfold import _

IGNORED_CHAINED_LINK_PREFIX = "ERROR: Dangerous link via another link was ignored : "
MAX_ERROR_LINES = 100
MAX_ERROR_LINE_LEN = 1000
MAX_SYMLINK_HOPS = 40

# (suffix, 7-Zip type, whether it can be protected by a password)
FORMATS = [
    (".zip", "zip", True),
    (".7z", "7z", True),
    (".tar.gz", "gzip", False),
    (".tar.xz", "xz", False),
    (".tar.bz2", "bzip2", False),
    (".tar", "tar", False),
]
# 7-Zip sees a .tar.gz as a gzip file holding a .tar file
COMPRESSORS = ("gzip", "xz", "bzip2", "zstd", "lzma", "Z")


class Error(Exception):
    pass


class PasswordError(Error):
    pass


class Cancelled(Error):
    pass


def get_program():
    """Returns the path of the 7-Zip command, or None if it is not installed."""
    for name in ("7zz", "7z", "7za"):
        path = shutil.which(name)
        if path:
            return path
    return None


def get_io_counter(pid, name):
    """Returns how many bytes a process has read ("rchar") or written ("wchar") so far."""
    try:
        with open("/proc/%d/io" % pid) as stream:
            for line in stream:
                key, _separator, value = line.partition(":")
                if key == name:
                    return int(value)
    except (OSError, ValueError):
        pass
    return 0


def get_tree_size(path):
    """Returns the size of a file, or of all the files of a folder."""
    if not os.path.isdir(path):
        return os.path.getsize(path) if os.path.exists(path) else 0
    return sum(os.path.getsize(os.path.join(root, name)) for root, _folders, names in os.walk(path)
               for name in names if os.path.exists(os.path.join(root, name)))


def format_error_lines(lines):
    """Caps error lines and individual line lengths so error dialogs remain bounded and readable."""
    shown = [
        line if len(line) <= MAX_ERROR_LINE_LEN else line[:MAX_ERROR_LINE_LEN] + "…"
        for line in lines[:MAX_ERROR_LINES]
    ]
    remaining = len(lines) - MAX_ERROR_LINES
    if remaining > 0:
        shown.append(ngettext("… and %d more error", "… and %d more errors", remaining) % remaining)
    return "\n".join(shown)


def _is_inside(base_real, path):
    try:
        return os.path.commonpath([base_real, path]) == base_real
    except ValueError:
        return False


def _is_safe_rel_path(path):
    if not path or "\x00" in path or "\ufffd" in path or os.path.isabs(path):
        return False
    return ".." not in path.split("/")


def parse_ignored_link(line, known_entries):
    """Parses a 7-Zip ignored chained-symlink error line into (rel_path, target), or None if ambiguous."""
    if not line.startswith(IGNORED_CHAINED_LINK_PREFIX):
        return None
    rest = line[len(IGNORED_CHAINED_LINK_PREFIX):]
    if " : " not in rest:
        return None
    if rest.count(" : ") == 1:
        return tuple(rest.split(" : ", 1))
    matches = []
    pos = rest.find(" : ")
    while pos != -1:
        rel_path = rest[:pos]
        target = rest[pos + 3:]
        norm_rel = "/".join(part for part in rel_path.split("/") if part not in ("", "."))
        if norm_rel in known_entries:
            matches.append((rel_path, target))
        pos = rest.find(" : ", pos + 1)
    return matches[0] if len(matches) == 1 else None


def _resolve_within_dest(dest_real, start_dir, target, pending_links, active, hops):
    """Walks a relative symlink target component by component, rejecting escapes, cycles, and deep chains."""
    if not target or "\x00" in target or "\ufffd" in target or os.path.isabs(target):
        return False, None
    cur_path = start_dir
    for part in target.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            cur_path = os.path.dirname(cur_path)
            if not _is_inside(dest_real, cur_path):
                return False, None
            continue
        cur_path = os.path.join(cur_path, part)
        if not _is_inside(dest_real, cur_path):
            return False, None
        next_target = None
        if cur_path in pending_links:
            next_target = pending_links[cur_path][1]
        elif os.path.islink(cur_path):
            try:
                next_target = os.readlink(cur_path)
            except OSError:
                return False, None
        if next_target is not None:
            if cur_path in active or hops[0] >= MAX_SYMLINK_HOPS:
                return False, None
            hops[0] += 1
            active.add(cur_path)
            ok, resolved = _resolve_within_dest(
                dest_real, os.path.dirname(cur_path), next_target, pending_links, active, hops
            )
            active.discard(cur_path)
            if not ok:
                return False, None
            cur_path = resolved
    return True, cur_path


def recreate_ignored_links(dest, ignored_lines, known_entries):
    """Safely recreates chained relative symlinks refused by 7-Zip -snld if they stay strictly within dest.
    Returns the original error lines for any links that could not be safely validated or created."""
    dest_real = os.path.realpath(dest)
    failed = []
    pending = {}
    ordered = []
    for line in ignored_lines:
        parsed = parse_ignored_link(line, known_entries)
        if parsed is None:
            failed.append(line)
            continue
        rel_path, target = parsed
        if not _is_safe_rel_path(rel_path):
            failed.append(line)
            continue
        link_path = os.path.normpath(os.path.join(dest_real, rel_path))
        if not _is_inside(dest_real, link_path) or link_path == dest_real:
            failed.append(line)
            continue
        pending[link_path] = (rel_path, target, line)
        ordered.append(link_path)

    for link_path in ordered:
        rel_path, target, line = pending[link_path]
        parent_real = os.path.realpath(os.path.dirname(link_path))
        if not _is_inside(dest_real, parent_real) or not os.path.isdir(parent_real):
            failed.append(line)
            continue
        ok, _resolved = _resolve_within_dest(
            dest_real, parent_real, target, pending, {link_path}, [0]
        )
        if not ok:
            failed.append(line)
            continue
        try:
            if os.path.lexists(link_path):
                if os.path.islink(link_path):
                    if os.readlink(link_path) != target:
                        failed.append(line)
                    continue
                if os.path.isfile(link_path) and os.path.getsize(link_path) == 0:
                    os.unlink(link_path)
                else:
                    failed.append(line)
                    continue
            os.symlink(target, link_path)
        except OSError:
            failed.append(line)
    return failed


def run(args, cwd=None, password=None, protect=False, cancelled=None, progress=None, total=0, counter="wchar",
        ignored_links=None):
    """Returns the output of 7-Zip. The password goes through its standard input, where ps can't see it:
    7-Zip asks for it when an archive needs it, and when -p, without a password, tells it to protect one.
    progress(fraction), from 0 to 1, is called while 7-Zip works. It is a guess: what 7-Zip has written
    ("wchar") or read ("rchar") so far, out of total bytes. It is not what 7-Zip itself says."""
    args = [get_program()] + args
    stdin = None
    if password is not None:
        if protect:
            # Place -p right after the command, to make sure it's before "--".
            args.insert(2, "-p")
        # twice: when it protects an archive, 7-Zip asks to confirm
        stdin = (password + "\n") * 2
    process = subprocess.Popen(args, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, errors="replace")
    while True:
        try:
            output, _unused = process.communicate(input=stdin, timeout=0.2)
            break
        except subprocess.TimeoutExpired:
            stdin = None
            if cancelled and cancelled():
                process.kill()
                process.communicate()
                raise Cancelled()
            if progress and total:
                progress(min(get_io_counter(process.pid, counter) / total, 1))
    if progress and total:
        progress(1)
    lowered = output.lower()
    # 7-Zip shows its prompt even when it gets the password from the standard input
    if "wrong password" in lowered or "encrypted archive" in lowered or (
            password is None and "enter password" in lowered):
        raise PasswordError()
    if "Unsupported Method" in output:
        raise Error(_("This archive uses a compression method that 7-Zip cannot read.\n"
                      "For rar archives, install the 7zip-rar package."))
    if process.returncode >= 2 or (process.returncode == 1 and "ERROR" in output):
        lines = [line for line in output.splitlines() if "ERROR" in line or "Can not" in line or "Cannot" in line]
        fallback_lines = [line for line in output.splitlines() if line.strip()][-3:]
        if ignored_links is not None:
            other_errors = []
            for line in lines:
                if line.startswith(IGNORED_CHAINED_LINK_PREFIX):
                    ignored_links.append(line)
                else:
                    other_errors.append(line)
            if not other_errors and ignored_links:
                return output
            lines = other_errors or fallback_lines
        else:
            lines = lines or fallback_lines
        raise Error(format_error_lines(lines))
    return output


def get_fields(block):
    """Returns the "key = value" lines of a block of the listing, as a dict."""
    result = {}
    for line in block.splitlines():
        key, separator, value = line.partition(" = ")
        if separator:
            result[key] = value
    return result


class Entry:
    def __init__(self, info):
        self.path = info["Path"]
        self.is_dir = info.get("Folder") == "+" or info.get("Attributes", "").startswith("D")
        self.size = int(info.get("Size") or 0)
        self.modified = info.get("Modified", "")[:16]
        self.encrypted = info.get("Encrypted") == "+"

    @property
    def name(self):
        return self.path.rpartition("/")[2]

    @property
    def parent(self):
        return self.path.rpartition("/")[0]


def get_listing(path, password, cancelled):
    """Returns the type of the archive and its entries."""
    output = run(["l", "-slt", "-spd", "-scsUTF-8", path], password=password, cancelled=cancelled)
    header, _separator, body = output.partition("\n----------\n")
    entries = [Entry(info) for info in map(get_fields, body.split("\n\n")) if "Path" in info]
    return get_fields(header).get("Type", ""), entries


class Archive:
    def __init__(self, path, password=None, cancelled=None, progress=None):
        self.path = path
        self.password = password
        self.source = path   # what 7-Zip works on: the .tar inside a .tar.gz
        self.tmp = None
        kind, entries = get_listing(path, password, cancelled)
        if kind in COMPRESSORS:
            # a compressed file: if what is inside is a tar, that is what we show
            self.tmp = tempfile.mkdtemp(prefix="unfold-")
            try:
                run(["x", "-y", "-o" + self.tmp, path], cancelled=cancelled, progress=progress,
                    total=os.path.getsize(path), counter="rchar")
                inner = os.path.join(self.tmp, os.listdir(self.tmp)[0])
                try:
                    inner_kind, inner_entries = get_listing(inner, None, cancelled)
                except Error:
                    inner_kind = None
                if inner_kind == "tar":
                    self.source = inner
                    entries = inner_entries
                else:
                    entries = [Entry({"Path": os.path.basename(inner), "Size": os.path.getsize(inner)})]
                    self.close()
            except BaseException:
                self.close()
                raise
        self.entries = {}
        for entry in entries:
            entry.path = "/".join(part for part in entry.path.split("/") if part not in ("", "."))
            if entry.path:
                self.entries[entry.path] = entry
        for path in list(self.entries):
            parent = self.entries[path].parent
            while parent and parent not in self.entries:
                self.entries[parent] = Entry({"Path": parent, "Folder": "+"})
                parent = self.entries[parent].parent
        self.encrypted = any(entry.encrypted for entry in entries)

    def close(self):
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)
            self.tmp = None

    def get_children(self, folder):
        """Returns the entries that are directly in this folder."""
        return [entry for entry in self.entries.values() if entry.parent == folder]

    def get_covered(self, selection):
        """Returns the entries that are selected, or inside a selected folder. None selects everything."""
        if selection is None:
            return list(self.entries.values())
        selected = selection if isinstance(selection, set) else set(selection)
        if not selected:
            return []
        prefixes = tuple(path + "/" for path in selected)
        return [entry for path, entry in self.entries.items() if path in selected or path.startswith(prefixes)]

    def needs_password(self, selection):
        """Whether an encrypted file is selected and the password is not known yet. None selects everything."""
        return self.password is None and any(entry.encrypted for entry in self.get_covered(selection))

    def get_conflicts(self, dest, selection):
        """Returns the files that extracting there would replace."""
        return [entry.path for entry in self.get_covered(selection)
                if not entry.is_dir and os.path.lexists(os.path.join(dest, entry.path))]

    def extract(self, dest, selection=None, overwrite=True, cancelled=None, progress=None):
        args = ["x", "-y", "-aoa" if overwrite else "-aos", "-snld", "-spd", "-scsUTF-8", "-o" + dest, self.source]
        listing = None
        if selection is not None:
            handle, listing = tempfile.mkstemp(prefix="unfold-list-")
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                stream.write("\n".join(sorted(selection)) + "\n")
            args.append("@" + listing)
        ignored = []
        try:
            total = sum(entry.size for entry in self.get_covered(selection) if not entry.is_dir)
            run(args, password=self.password, cancelled=cancelled, progress=progress, total=total,
                ignored_links=ignored)
        finally:
            if listing:
                os.remove(listing)
        if ignored:
            failed = recreate_ignored_links(dest, ignored, self.entries)
            if failed:
                raise Error(format_error_lines(failed))


def create(out, fmt, sources, password=None, cancelled=None, progress=None):
    """Makes the archive out of these files and folders, replacing any file that is already there."""
    suffix, kind, can_protect = fmt
    if not can_protect:
        password = None
    if os.path.lexists(out):
        os.remove(out)
    tmp = tempfile.mkdtemp(prefix="unfold-")
    try:
        target = out
        if kind in COMPRESSORS:
            target = os.path.join(tmp, os.path.basename(out)[:-len(suffix)] + ".tar")
        options = ["-t" + ("tar" if kind in COMPRESSORS else kind), "-spd"]
        if password and kind == "zip":
            options.append("-mem=AES256")
        if password and kind == "7z":
            options.append("-mhe=on")   # the names of the files are hidden too
        parents = {}
        for source in sources:
            source = source.rstrip("/")
            parents.setdefault(os.path.dirname(source), []).append(os.path.basename(source))
        # one run of 7-Zip per folder that the files come from. For a compressed tar they only make the tar, which
        # is quick: what takes time, and what the progress shows, is the compression of it
        def get_step_progress(number):
            if progress and kind not in COMPRESSORS:
                return lambda fraction: progress((number + fraction) / len(parents))

        for number, (parent, names) in enumerate(parents.items()):
            total = sum(get_tree_size(os.path.join(parent, name)) for name in names)
            run(["a"] + options + [target, "--"] + names, cwd=parent, password=password or None, protect=bool(password),
                cancelled=cancelled, progress=get_step_progress(number), total=total, counter="rchar")
        if kind in COMPRESSORS:
            run(["a", "-t" + kind, out, target], cancelled=cancelled, progress=progress,
                total=os.path.getsize(target), counter="rchar")
    except BaseException:
        if os.path.lexists(out):
            os.remove(out)
        raise
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def get_archive_stem(path):
    """Returns the name of an archive without what makes it one: files.tar.gz gives files."""
    stem = os.path.splitext(os.path.basename(path))[0]
    if stem.lower().endswith(".tar"):
        stem = stem[:-4]
    return stem or os.path.basename(path)

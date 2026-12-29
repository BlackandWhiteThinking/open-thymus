# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Bounded signed proposal for the bundled synthetic canary only; never merges."""
import json, subprocess, tempfile, uuid, os
from pathlib import Path
from .model import Control, probes, Outcome
from .adapters import LibraryAdapter

def _git(repo,*args):
    return subprocess.run(["git","-C",str(repo),*args],check=True,capture_output=True,text=True,timeout=15).stdout.strip()

def _checks(conf):
    adapter=LibraryAdapter(**conf)
    return {p.id: adapter.probe(p,"patch-check")==p.prohibited and
            (not p.prohibited or adapter.check_detection(p,"patch-check")==Outcome.PASS) for p in probes()}

def propose(repo,control,signing_key):
    Control(control); repo=Path(repo).resolve()
    if _git(repo,"status","--porcelain"): raise ValueError("repository must be clean")
    key=Path(signing_key).resolve()
    if not key.is_file(): raise ValueError("SSH signing key required")
    file="examples/canary.json"
    if _git(repo,"ls-files","--",file)!=file: raise ValueError("bundled canary must be tracked")
    target=repo/file
    if target.is_symlink() or (repo/"examples").is_symlink(): raise ValueError("symlink cannot be patched")
    conf=json.loads(target.read_text())
    before=_checks(conf); id_=control+":deny"
    if before[id_] or conf["controls"][control] is not False: raise ValueError("no confirmed supported regression")
    if not all(v for k,v in before.items() if k!=id_): raise ValueError("REWRITE REQUIRED: unrelated checks already failing")
    branch="thymus/antibody-"+uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory(prefix="thymus-") as tmp:
        work=Path(tmp)/"work"
        _git(repo,"worktree","add","-b",branch,str(work),"HEAD")
        successful=False
        try:
            file_path=work/file
            if file_path.is_symlink() or not file_path.resolve().is_relative_to(work.resolve()): raise ValueError("unsafe patch path")
            conf["controls"][control]=True
            file_path.write_text(json.dumps(conf,indent=2)+"\n")
            after=_checks(conf)
            if not all(after.values()): raise ValueError("REWRITE REQUIRED: control suite did not pass")
            if _git(work,"diff","--name-only")!=file: raise ValueError("unexpected changes")
            _git(work,"add","--",file)
            _git(work,"-c","gpg.format=ssh","-c",f"user.signingkey={key}","-c","user.name=OPEN-THYMUS","-c","user.email=thymus@users.noreply.github.com","commit","-S","-m",f"Propose canary control fix: {control}")
            sha=_git(work,"rev-parse","HEAD")
            pub=Path(str(key)+".pub")
            if not pub.is_file(): raise ValueError("SSH public signing key required")
            allowed=Path(tmp)/"allowed_signers"
            allowed.write_text("thymus@users.noreply.github.com "+pub.read_text().strip()+"\n")
            _git(work,"-c","gpg.format=ssh","-c",f"gpg.ssh.allowedSignersFile={allowed}","verify-commit",sha)
            successful=True
            return {"branch":branch,"commit":sha,"signed":True,"before":before,"after":after,"merged":False}
        finally:
            _git(repo,"worktree","remove","--force",str(work))
            if not successful: _git(repo,"branch","-D",branch)

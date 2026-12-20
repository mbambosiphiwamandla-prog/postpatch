"""Analysis of the exported ASP.NET temporary compilation cache.

Attackers abuse the ASP.NET compilation pipeline because it turns injected source
into a loaded assembly without dropping a conventional web shell.
"""

from typing import List

from . import rules
from .bundle import Bundle
from .content import EXEC_SINKS, REQUEST_SOURCES, _tokens_present
from .model import Finding, iso

SOURCE_EXTENSIONS = {".cs", ".vb"}
ASSEMBLY_EXTENSIONS = {".dll"}


def analyze(bundle: Bundle) -> List[Finding]:
    findings: List[Finding] = []
    for item in bundle.cache_files:
        name = item.rel.rsplit("/", 1)[-1].lower()
        ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""

        if ext in SOURCE_EXTENSIONS:
            text = bundle.read_text(item)
            lower = text.lower()
            sources = _tokens_present(lower, REQUEST_SOURCES)
            sinks = _tokens_present(lower, EXEC_SINKS)
            if sources or sinks:
                findings.append(
                    rules.make(
                        "PP-CACHE-001",
                        evidence=[
                            "compiled source in the cache: %s" % item.rel,
                            "request input: %s" % (", ".join(sources) or "none"),
                            "execution sink: %s" % (", ".join(sinks) or "none"),
                        ],
                        artifact=item.rel,
                    )
                )
        elif ext in ASSEMBLY_EXTENSIONS:
            if (
                bundle.host.patch_installed_at
                and item.mtime
                and item.mtime > bundle.host.patch_installed_at
            ):
                findings.append(
                    rules.make(
                        "PP-CACHE-002",
                        evidence=[
                            "cached assembly written %s, after the closing update at %s"
                            % (iso(item.mtime), iso(bundle.host.patch_installed_at)),
                            "file: %s" % item.rel,
                        ],
                        artifact=item.rel,
                    )
                )
    return findings

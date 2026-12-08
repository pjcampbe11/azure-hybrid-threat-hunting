"""
Builds docs/guide/*.md into a print-ready PDF with a clickable table of contents and bookmarks.

    python3 docs/guide/build/build_guide.py [--out path.pdf]

Steps:
  1. Read chapters in file-name order, swap {{diagram:name}} for inline SVG figures.
  2. Markdown -> HTML (tables, fenced code, heading ids).
  3. Build a TOC of H1/H2 headings that links to each heading's id.
  4. Pass 1: print with headless Chrome, find which page each heading landed on.
  5. Pass 2: print again with page numbers in the TOC. Chrome turns #id links into internal
     PDF links and --generate-pdf-document-outline adds the bookmark tree.
Needs: python-markdown, pypdf, Google Chrome / Chromium on PATH.
"""
import argparse, glob, html, os, re, shutil, subprocess, sys, tempfile
import markdown
from pypdf import PdfReader

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from diagrams import DIAGRAMS  # noqa: E402

GUIDE_DIR = os.path.dirname(HERE)
TITLE = "Threat Hunting in Azure and Microsoft Hybrid Environments"
SUBTITLE = "A practitioner's guide: architecture, logs, access, tooling and hunts across Entra ID, Azure, Microsoft 365, Defender, Sentinel, AD FS, Entra Connect and Exchange"
EDITION = "Edition 1.0 · December 2026 · companion repo: azure-hybrid-threat-hunting"
AUTHOR = "Pat Campbell"

CSS = r"""
@page { size: Letter; margin: 0.8in 0.75in 0.8in 0.75in;
  @bottom-center { content: counter(page); font: 9pt Inter, Arial, sans-serif; color: #5B6573; }
  @top-right { content: "Threat Hunting in Azure & Microsoft Hybrid Environments"; font: 8pt Inter, Arial, sans-serif; color: #8A93A0; } }
@page cover { margin: 0; @bottom-center { content: none; } @top-right { content: none; } }
@page toc { @top-right { content: none; } }
html { font-family: Inter, 'Segoe UI', Arial, sans-serif; font-size: 10.6pt; line-height: 1.45; color: #1d2430; }
body { margin: 0; }
.cover { page: cover; height: 11in; width: 8.5in; box-sizing: border-box; padding: 1.4in 0.9in 0.8in 0.9in;
  background: linear-gradient(160deg, #1F3A5F 0%, #2E6DB4 70%, #1A8C7A 100%); color: white; page-break-after: always; position: relative; }
.cover .kicker { font-size: 11pt; letter-spacing: 0.18em; text-transform: uppercase; opacity: 0.85; }
.cover .ct { font-weight: 700; font-size: 32pt; line-height: 1.12; margin: 0.25in 0 0.25in 0; border: none; color: white; page-break-before: avoid; }
.cover .sub { font-size: 13pt; line-height: 1.45; max-width: 6.2in; opacity: 0.95; }
.cover .meta { position: absolute; bottom: 0.9in; left: 0.9in; font-size: 10.5pt; opacity: 0.9; }
.toc { page: toc; page-break-after: always; }
.toc h1 { page-break-before: avoid; }
.toc ol { list-style: none; padding: 0; margin: 0; }
.toc li { display: flex; align-items: baseline; margin: 0; }
.toc li.l1 { font-weight: 600; margin-top: 7pt; font-size: 10.8pt; }
.toc li.l2 { padding-left: 18pt; font-size: 9.8pt; color: #333; }
.toc li a { color: inherit; text-decoration: none; }
.toc li .dots { flex: 1; border-bottom: 1px dotted #9AA3AE; margin: 0 5pt 3pt 5pt; }
.toc li .pg { min-width: 18pt; text-align: right; }
h1 { font-size: 20pt; color: #1F3A5F; border-bottom: 2.5px solid #2E6DB4; padding-bottom: 5pt; margin: 0 0 12pt 0; page-break-before: always; }
h2 { font-size: 14pt; color: #2E6DB4; margin: 18pt 0 6pt 0; page-break-after: avoid; }
h3 { font-size: 11.5pt; color: #1F3A5F; margin: 13pt 0 4pt 0; page-break-after: avoid; }
p { margin: 0 0 7pt 0; }
a { color: #2E6DB4; }
code { font-family: 'DejaVu Sans Mono', Consolas, monospace; font-size: 8.6pt; background: #EEF2F7; padding: 0 2pt; border-radius: 2pt; }
pre { background: #F4F6F9; border: 1px solid #D5DCE4; border-left: 3px solid #2E6DB4; padding: 7pt 9pt; font-size: 8.4pt; line-height: 1.35;
  white-space: pre-wrap; word-break: break-word; page-break-inside: avoid; border-radius: 3pt; }
pre code { background: none; padding: 0; font-size: inherit; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0 11pt 0; font-size: 9pt; page-break-inside: auto; }
tr { page-break-inside: avoid; }
th { background: #1F3A5F; color: white; text-align: left; padding: 4pt 5pt; font-weight: 600; }
td { border-bottom: 1px solid #D5DCE4; padding: 3.5pt 5pt; vertical-align: top; }
tr:nth-child(even) td { background: #F7F9FB; }
td code, th code { font-size: 8pt; word-break: break-word; }
ul, ol { margin: 0 0 8pt 0; padding-left: 18pt; }
li { margin-bottom: 2.5pt; }
figure { margin: 10pt 0 14pt 0; page-break-inside: avoid; text-align: center; }
figure svg { width: 100%; height: auto; max-height: 4.6in; }
figcaption { font-size: 8.8pt; color: #5B6573; font-style: italic; margin-top: 4pt; }
.callout { border-radius: 4pt; padding: 7pt 10pt; margin: 8pt 0 11pt 0; font-size: 9.6pt; page-break-inside: avoid; }
.callout.note { background: #E3EEFA; border-left: 4px solid #2E6DB4; }
.callout.tip { background: #E0F3EF; border-left: 4px solid #1A8C7A; }
.callout.warn { background: #FCEFE1; border-left: 4px solid #D9822B; }
"""


def slug(text, used):
    s = re.sub(r"<[^>]+>", "", text)
    s = html.unescape(s).lower()
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-") or "section"
    base, i = s, 2
    while s in used:
        s = f"{base}-{i}"; i += 1
    used.add(s)
    return s


def build_body():
    md_text = ""
    for f in sorted(glob.glob(os.path.join(GUIDE_DIR, "*.md"))):
        md_text += open(f, encoding="utf-8").read() + "\n\n"
    figures = {}
    def repl(m):
        name = m.group(1)
        fn, cap = DIAGRAMS[name]
        token = f"DIAGRAMTOKEN{name.upper()}"
        figures[token] = f'<figure>{fn()}<figcaption>{html.escape(cap)}</figcaption></figure>'
        return f"\n\n{token}\n\n"
    md_text = re.sub(r"\{\{diagram:([a-z0-9]+)\}\}", repl, md_text)
    body = markdown.markdown(md_text, extensions=["tables", "fenced_code", "sane_lists"])
    for token, fig in figures.items():
        body = body.replace(f"<p>{token}</p>", fig)
    # Heading ids + TOC entries for h1/h2.
    used, toc = set(), []
    def hrepl(m):
        lvl, inner = int(m.group(1)), m.group(2)
        hid = slug(inner, used)
        if lvl <= 2:
            toc.append((lvl, re.sub(r"<[^>]+>", "", inner), hid))
        return f'<h{lvl} id="{hid}">{inner}</h{lvl}>'
    body = re.sub(r"<h([1-3])>(.*?)</h\1>", hrepl, body)
    return body, toc


def page_html(body, toc, pages):
    items = []
    for lvl, txt, hid in toc:
        pg = pages.get(hid, "")
        items.append(f'<li class="l{lvl}"><a href="#{hid}">{txt}</a><span class="dots"></span><a class="pg" href="#{hid}">{pg}</a></li>')
    cover = (f'<section class="cover"><div class="kicker">Practitioner&#39;s guide</div><div class="ct">{html.escape(TITLE)}</div>'
             f'<div class="sub">{html.escape(SUBTITLE)}</div><div class="meta">{html.escape(AUTHOR)}<br>{html.escape(EDITION)}</div></section>')
    tocsec = f'<section class="toc"><h1 id="contents">Contents</h1><ol>{"".join(items)}</ol><span style="color:white;font-size:1pt">zzendoftoczz</span></section>'
    return f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{html.escape(TITLE)}</title><style>{CSS}</style></head><body>{cover}{tocsec}{body}</body></html>'


def chrome():
    for c in ("google-chrome", "chromium", "chromium-browser", "chrome"):
        if shutil.which(c): return shutil.which(c)
    sys.exit("Chrome/Chromium not found")


def print_pdf(html_path, pdf_path):
    subprocess.run([chrome(), "--headless=new", "--disable-gpu", "--no-sandbox", "--no-pdf-header-footer",
                    "--generate-pdf-document-outline", f"--print-to-pdf={pdf_path}", f"file://{html_path}"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def find_pages(pdf_path, toc):
    reader = PdfReader(pdf_path)
    # Compare letters/digits only: text extraction can split or re-space words and punctuation.
    norm = lambda t: re.sub(r"[^a-z0-9]", "", html.unescape(t).lower())
    texts = [norm(p.extract_text() or "") for p in reader.pages]
        # An invisible marker at the end of the TOC tells us where the body starts.
    start = next((i + 1 for i, t in enumerate(texts) if "zzendoftoczz" in t), 0)
    pages, cursor = {}, start
    for lvl, txt, hid in toc:
        needle = norm(txt)[:30]
        for i in range(cursor, len(texts)):
            if needle in texts[i]:
                pages[hid] = i + 1; cursor = i; break
    return pages


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(GUIDE_DIR, "Azure-Hybrid-Threat-Hunting-Practitioners-Guide.pdf"))
    a = ap.parse_args()
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    body, toc = build_body()
    tmp = tempfile.mkdtemp()
    h1, p1 = os.path.join(tmp, "pass1.html"), os.path.join(tmp, "pass1.pdf")
    open(h1, "w", encoding="utf-8").write(page_html(body, toc, {hid: "000" for _, _, hid in toc}))
    print_pdf(h1, p1)
    pages = find_pages(p1, toc)
    missing = [t for _, t, hid in toc if hid not in pages]
    h2 = os.path.join(tmp, "guide.html")
    open(h2, "w", encoding="utf-8").write(page_html(body, toc, pages))
    print_pdf(h2, a.out)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    print(f"PDF: {a.out}  ({len(PdfReader(a.out).pages)} pages, {len(toc)} TOC entries, {len(missing)} without page numbers)")
    for t in missing: print("  no page found for:", t)


if __name__ == "__main__":
    main()

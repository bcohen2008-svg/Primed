# Builds public/ from the single-source app (readiness/index.html) + the web shim.
import shutil, pathlib, sys
src = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "app/index.html").read_text()
shim = pathlib.Path("shim.js").read_text()
src = src.replace('<link rel="artifact-thumbnail" href="thumb.png">\n', '')
i = src.rfind("<script>")
out = src[:i] + "<script>\n" + shim + "\n</script>\n" + src[i:]
out = out.replace("<head>", '<head>\n<link rel="icon" href="/logo.png">', 1)
pathlib.Path("public/index.html").write_text(out)
for f in ["logo.png", "privacy.html", "terms.html"]:
    pass  # static pages live in public/ already
print("built", len(out))

# Builds public/ from the single-source app (readiness/index.html) + the web shim.
import shutil, pathlib, sys
src = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "app/index.html").read_text()
shim = pathlib.Path("shim.js").read_text()
src = src.replace('<link rel="artifact-thumbnail" href="thumb.png">\n', '')
i = src.rfind("<script>")
out = src[:i] + "<script>\n" + shim + "\n</script>\n" + src[i:]
HEAD = """<head>
<link rel="icon" href="/icon-192.png">
<link rel="manifest" href="/manifest.webmanifest">
<meta name="theme-color" content="#0a0f1c">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="Primed">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">"""
out = out.replace("<head>", HEAD, 1)
pathlib.Path("public/index.html").write_text(out)
for f in ["logo.png", "privacy.html", "terms.html"]:
    pass  # static pages live in public/ already
print("built", len(out))

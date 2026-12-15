"""
Renders winscope.ico from the same glyph winscope_tray.make_icon() draws for
the tray, so the .exe icon and the tray icon are one piece of artwork (as
NetScope's make_appicon.py does).

    python make_appicon.py
"""
from winscope_tray import make_icon

SIZES = [16, 20, 24, 32, 48, 64, 128, 256]

if __name__ == "__main__":
    imgs = [make_icon("idle", s) for s in SIZES]
    imgs[-1].save("winscope.ico", format="ICO",
                  sizes=[(s, s) for s in SIZES], append_images=imgs[:-1])
    print("wrote winscope.ico")

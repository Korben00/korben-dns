#!/usr/bin/env python3
"""Render the original Korben SVG into native vector and icon resources."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET


def build_brand(project, resources):
    converter = shutil.which("rsvg-convert")
    if not converter:
        raise RuntimeError("rsvg-convert is required to build the vector mascot and app icon")
    mascot = project / "resources/branding/mascot.svg"
    subprocess.run([converter, "-f", "pdf", "-o", resources / "mascot.pdf", mascot], check=True)
    with tempfile.TemporaryDirectory(prefix="korben-brand-", dir="/private/tmp") as folder:
        temporary = Path(folder)
        namespace = "http://www.w3.org/2000/svg"
        ET.register_namespace("", namespace)
        root = ET.Element(f"{{{namespace}}}svg", {"width": "1024", "height": "1024", "viewBox": "0 0 1024 1024"})
        ET.SubElement(root, f"{{{namespace}}}rect", {"x": "96", "y": "96", "width": "832", "height": "832", "rx": "188", "fill": "#556d8d"})
        ET.SubElement(root, f"{{{namespace}}}rect", {"x": "112", "y": "112", "width": "800", "height": "800", "rx": "172", "fill": "#fcfcfa"})
        baby = ET.parse(mascot).getroot()
        baby.attrib.update({"x": "190", "y": "190", "width": "644", "height": "644"})
        root.append(baby)
        icon_svg = temporary / "app-icon.svg"
        ET.ElementTree(root).write(icon_svg)
        master = temporary / "master.png"
        subprocess.run([converter, "-w", "1024", "-h", "1024", "-o", master, icon_svg], check=True)
        iconset = temporary / "KorbenDNS.iconset"; iconset.mkdir()
        for size in [16, 32, 128, 256, 512]:
            for scale in [1, 2]:
                pixels = size * scale
                name = f"icon_{size}x{size}" + ("@2x" if scale == 2 else "") + ".png"
                subprocess.run(["/usr/bin/sips", "-z", str(pixels), str(pixels), master, "--out", iconset / name], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["/usr/bin/iconutil", "-c", "icns", "-o", resources / "KorbenDNS.icns", iconset], check=True)

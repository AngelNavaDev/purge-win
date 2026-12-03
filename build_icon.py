from pathlib import Path
from PIL import Image, ImageDraw

Path("assets").mkdir(exist_ok=True)
size = 512
img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
draw = ImageDraw.Draw(img)

# Base circular/squircle oscuro (#0B0D12) con borde dorado metálico (#D4AF37)
margin = 24
draw.rounded_rectangle(
    [margin, margin, size - margin, size - margin],
    radius=110,
    fill=(11, 13, 18, 255),
    outline=(212, 175, 55, 255),
    width=14,
)

# Anillo interior cian sutil (#38BDF8)
inner = 86
draw.ellipse(
    [inner, inner, size - inner, size - inner],
    outline=(56, 189, 248, 180),
    width=8,
)

# Monograma "P" estilizado en dorado metálico
draw.rounded_rectangle([185, 145, 225, 370], radius=12, fill=(212, 175, 55, 255))
draw.pieslice([185, 145, 345, 275], start=270, end=90, fill=(212, 175, 55, 255))
draw.pieslice([225, 180, 305, 240], start=270, end=90, fill=(11, 13, 18, 255))

# Exportar con todas las resoluciones estándar de Windows
icon_sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
img.save("assets/purge.ico", format="ICO", sizes=icon_sizes)
print("Icono generado en assets/purge.ico")
import json

ROI_PIXEL = [650, 0, 2650, 2100]
FRAME_WIDTH = 3840
FRAME_HEIGHT = 2160

x1, y1, x2, y2 = ROI_PIXEL

x1_norm = x1 / FRAME_WIDTH
y1_norm = y1 / FRAME_HEIGHT
x2_norm = x2 / FRAME_WIDTH
y2_norm = y2 / FRAME_HEIGHT

fr_roi = [
    [
        [x1_norm, y1_norm],
        [x2_norm, y1_norm],
        [x2_norm, y2_norm],
        [x1_norm, y2_norm]
    ]
]

print("Pixel ROI:", ROI_PIXEL)
print("Frame size:", FRAME_WIDTH, "x", FRAME_HEIGHT)
print("\nNormalized fr_roi:")
print(json.dumps({"fr_roi": fr_roi}, indent=2))


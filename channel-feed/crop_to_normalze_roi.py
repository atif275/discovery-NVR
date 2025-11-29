import cv2
import os

Image_path = "image/admin_dpro_40seattle_23.25.135.66_554_Streaming_Channels_1501.jpg"
fr_roi = [
    [
        [
            0.169270833333333,
            0.0
          ],
          [
            0.690104166666667,
            0.0
          ],
          [
            0.690104166666667,
            0.972222222222222
          ],
          [
            0.169270833333333,
            0.972222222222222
          ]
    ]
]

image = cv2.imread(Image_path)
img_height, img_width = image.shape[:2]

roi_bbox = fr_roi[0]
min_x = min(point[0] for point in roi_bbox)
min_y = min(point[1] for point in roi_bbox)
max_x = max(point[0] for point in roi_bbox)
max_y = max(point[1] for point in roi_bbox)

x1_pixel = int(min_x * img_width)
y1_pixel = int(min_y * img_height)
x2_pixel = int(max_x * img_width)
y2_pixel = int(max_y * img_height)

x1_pixel = x1_pixel if x1_pixel % 2 == 0 else x1_pixel - 1
y1_pixel = y1_pixel if y1_pixel % 2 == 0 else y1_pixel - 1
x2_pixel = x2_pixel if x2_pixel % 2 == 0 else x2_pixel + 1
y2_pixel = y2_pixel if y2_pixel % 2 == 0 else y2_pixel + 1

x1_pixel = max(0, min(x1_pixel, img_width - 1))
y1_pixel = max(0, min(y1_pixel, img_height - 1))
x2_pixel = max(x1_pixel + 2, min(x2_pixel, img_width))
y2_pixel = max(y1_pixel + 2, min(y2_pixel, img_height))

cropped_image = image[y1_pixel:y2_pixel, x1_pixel:x2_pixel]

base_name = os.path.splitext(os.path.basename(Image_path))[0]
output_dir = os.path.dirname(Image_path) if os.path.dirname(Image_path) else "."
output_path = os.path.join(output_dir, f"{base_name}_fr_roi_cropped.jpg")

cv2.imwrite(output_path, cropped_image)
print(f"Original: {img_width} x {img_height}")
print(f"ROI pixel: [{x1_pixel}, {y1_pixel}, {x2_pixel}, {y2_pixel}]")
print(f"Cropped: {x2_pixel - x1_pixel} x {y2_pixel - y1_pixel}")
print(f"Saved: {output_path}")


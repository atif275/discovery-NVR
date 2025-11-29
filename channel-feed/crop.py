import cv2
import os

ROI = [650, 0, 2650, 2100]
Image_path = "image/admin_dpro_40seattle_23.25.135.66_554_Streaming_Channels_1501.jpg"

image = cv2.imread(Image_path)
img_height, img_width = image.shape[:2]
# img_height, img_width = 1080, 1920
x1, y1, x2, y2 = ROI
x1 = max(0, min(x1, img_width - 1))
y1 = max(0, min(y1, img_height - 1))
x2 = max(x1 + 1, min(x2, img_width))
y2 = max(y1 + 1, min(y2, img_height))

cropped_image = image[y1:y2, x1:x2]

base_name = os.path.splitext(os.path.basename(Image_path))[0]
output_dir = os.path.dirname(Image_path) if os.path.dirname(Image_path) else "."
output_path = os.path.join(output_dir, f"{base_name}_cropped.jpg")

cv2.imwrite(output_path, cropped_image)
print(f"Original: {img_width} x {img_height}")
print(f"ROI: {x2 - x1} x {y2 - y1}")
print(f"Saved: {output_path}")

import json
import os
import sys

import cv2
import numpy as np
from tensorflow.keras.applications.efficientnet import preprocess_input
from tensorflow.keras.models import load_model


def main() -> int:
    if len(sys.argv) != 3:
        print(json.dumps({"error": "Usage: deepfake_external_infer.py <model_path> <image_path>"}))
        return 1

    model_path = sys.argv[1]
    image_path = sys.argv[2]

    try:
        model = load_model(model_path, compile=False)
        input_shape = model.input_shape[0] if isinstance(model.input_shape, list) else model.input_shape
        width = int(input_shape[2] or 224)
        height = int(input_shape[1] or 224)

        image_bgr = cv2.imread(image_path)
        if image_bgr is None:
            raise ValueError(f"Unable to load image: {image_path}")

        rgb = cv2.cvtColor(cv2.resize(image_bgr, (width, height)), cv2.COLOR_BGR2RGB)
        processed = preprocess_input(rgb.astype(np.float32))
        prediction = model.predict(np.expand_dims(processed, axis=0), verbose=0)
        raw_score = float(np.asarray(prediction).reshape(-1)[0])

        print(json.dumps({
            "raw_model_output": raw_score,
            "input_shape": list(input_shape) if isinstance(input_shape, (list, tuple)) else str(input_shape),
        }))
        return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

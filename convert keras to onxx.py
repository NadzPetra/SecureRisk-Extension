import os
import json
from tensorflow import keras
import tf2onnx
import onnx

# Your actual path
MODEL_DIR = r'C:\Users\USER\Documents\Sem 5\Fyp 1\SecureRisk(2)\SecureRisk-extension\tfjs_models'
OUTPUT_DIR = MODEL_DIR  # Save ONNX in same folder

# Load models
url_model = keras.models.load_model(os.path.join(MODEL_DIR, 'url_model.h5'))
content_model = keras.models.load_model(os.path.join(MODEL_DIR, 'content_model.h5'))

# Convert to ONNX
import tensorflow as tf

url_spec = (tf.TensorSpec((None, 25), tf.float32, name="input"),)
content_spec = (tf.TensorSpec((None, 12), tf.float32, name="input"),)

url_onnx, _ = tf2onnx.convert.from_keras(url_model, input_signature=url_spec, opset=13)
content_onnx, _ = tf2onnx.convert.from_keras(content_model, input_signature=content_spec, opset=13)

onnx.save(url_onnx, os.path.join(OUTPUT_DIR, 'url_model.onnx'))
onnx.save(content_onnx, os.path.join(OUTPUT_DIR, 'content_model.onnx'))

print("ONNX models saved!")
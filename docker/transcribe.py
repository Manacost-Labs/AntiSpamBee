"""One bounded 16 kHz, mono, signed 16-bit PCM excerpt. No audio files or network."""

import ctypes as c
import json
import sys


vosk = c.CDLL("/opt/vosk/libvosk.so")


def api(name, result, *args):
    func = getattr(vosk, "vosk_" + name)
    func.restype = result
    func.argtypes = args
    return func


api("set_log_level", None, c.c_int)(-1)
model = api("model_new", c.c_void_p, c.c_char_p)(b"/opt/vosk/model")
if not model:
    sys.exit(1)
recognizer = api("recognizer_new", c.c_void_p, c.c_void_p, c.c_float)(model, 16000)
if not recognizer:
    sys.exit(1)
accept = api("recognizer_accept_waveform", c.c_int, c.c_void_p, c.c_char_p, c.c_int)
result = api("recognizer_result", c.c_char_p, c.c_void_p)
finish = api("recognizer_final_result", c.c_char_p, c.c_void_p)
data = sys.stdin.buffer.read(640001)
if not data or len(data) > 640000 or len(data) % 2:
    sys.exit(1)
for start in range(0, len(data), 8000):
    chunk = data[start:start + 8000]
    state = accept(recognizer, chunk, len(chunk))
    if state < 0:
        sys.exit(1)
    if state == 1:
        print(json.loads(result(recognizer))["text"])
print(json.loads(finish(recognizer))["text"])

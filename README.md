# Ghanshyam Physics

Admin, teacher and student app for coaching (Class 6-12, NEET, JEE; CBSE, ICSE, ISC, UP Board).

## Run on a computer
1. Install Python 3.10 or newer from python.org (on Windows tick "Add Python to PATH").
2. Unzip, open a terminal in the `ghanshyam_physics` folder.
3. `pip install -r requirements.txt`
4. `python app.py`
5. Open http://localhost:5000

The first run prints the admin password and saves it in `data/admin_password.txt`.
Login with `admin`, change the password, then delete that file.

## First use
1. Teachers and students register from the login page.
2. Admin approves them.
3. Admin creates a batch, assigns a teacher, adds students.
4. Teacher schedules live classes (paste a Google Meet, Zoom or YouTube Live link) and shares material.
5. Admin adds fees and marks them paid. Students see dues and receipts.

## Put it online (so students can use their phones)
Example with PythonAnywhere:
1. Create an account, upload the zip, and unzip it in your home folder.
2. In a Bash console: `pip install --user -r ghanshyam_physics/requirements.txt`
3. Web tab > Add a new web app > Manual configuration.
4. In the WSGI file, replace the contents with (change YOURNAME):

```python
import os, sys
os.environ["GP_HTTPS"] = "1"
sys.path.insert(0, "/home/YOURNAME/ghanshyam_physics")
from app import app as application
```

5. Reload, then turn on "Force HTTPS".
6. Read the admin password from `ghanshyam_physics/data/admin_password.txt`.

On a phone, open the site in Chrome > menu > "Add to Home screen".

## Important
- Back up `data/app.db` regularly. It holds all your records.
- Do not share the `data` folder.
- Forgotten password: admin uses People > Reset password.

## Not included
Online fee payment (needs a Razorpay or similar merchant account), OTP/SMS, built-in video
(live classes open in Meet/Zoom/YouTube), attendance, tests, and a Play Store APK.

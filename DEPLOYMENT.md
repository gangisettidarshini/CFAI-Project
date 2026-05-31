# Deployment Guide

This is the Python + SQLite version of the Smart Parking Allocation System.

GitHub stores the project code. To get a public website link, deploy the GitHub repository using Render.

## Upload These Files To GitHub

```text
app.py
README.md
DEPLOYMENT.md
requirements.txt
render.yaml
.gitignore
templates/
static/
```

Do not upload:

```text
parking.db
outputs/
work/
__pycache__/
```

The database file is created automatically when the website runs.

## Render Deployment Steps

1. Create a GitHub repository.
2. Upload the project files listed above.
3. Go to https://render.com.
4. Sign in with GitHub.
5. Choose New +.
6. Choose Web Service.
7. Select your GitHub repository.
8. Render will detect `render.yaml`.
9. Click Deploy.

After deployment, Render gives you a public link like:

```text
https://smart-parking-allocation-system.onrender.com
```

Anyone can open that link and use the website.

## Note About SQLite

SQLite works for a college project demo. On free hosting, the database can reset if the server restarts or redeploys. For a permanent production app, use PostgreSQL or MySQL.

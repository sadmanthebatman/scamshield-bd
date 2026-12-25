# ScamShield BD

Checks a Bangla, English or Banglish SMS or link for signs of a scam. CSE496 course project.

Demo: https://demo-visualize-project.vercel.app

## How it works

A message goes to three parts. Each gives a score from 0 to 100, and the highest score decides:
safe (0-29), suspicious (30-59) or dangerous (60-100). If the input is only a link, only the link
checker is used, because the other two were made for messages.

| Folder | Part |
|---|---|
| `mahamudul_data_and_rules/` | Clean data and message rules |
| `Tohsin_ML models/` | ML model notebook (TF-IDF + Logistic Regression) |
| `abir_link_checker/` | Link checker and threat report |
| `backend/` | FastAPI: joins the three scores (`app/combine.py`), database, tests |
| `frontend/` | Next.js: Check, Dashboard and Test results pages |
| `deploy/` | Puts both on Vercel |

The members' folders are used as they are. The backend imports them.

## Run it

Needs Python 3.12 and Node 20 or newer. Use two terminals.

```sh
cd backend
python3.12 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/uvicorn app.main:app --port 8000
```

```sh
cd frontend
npm install
npm run dev
```

Open http://localhost:3000. On Windows, use `.venv\Scripts\` in place of `.venv/bin/`.

## Other commands

Run these in `backend/`.

| Command | What it does |
|---|---|
| `.venv/bin/python seed_demo.py` | Adds 170 demo checks to the dashboard, marked as demo data |
| `.venv/bin/python seed_demo.py --clear` | Removes them |
| `.venv/bin/python train_model.py` | Trains the model again from `train.csv` |
| `.venv/bin/python evaluate.py` | Measures everything again for the Test results page |
| `.venv/bin/python -m pytest` | Runs the tests |

After changing the rules, link checker or model, run `evaluate.py` and then `seed_demo.py --export`.

## Results

A message counts as caught when it scores 30 or more.

| Test messages | Scams caught | False alarms |
|---|---|---|
| BangalaBarta | 81 of 87 | 8 of 123 |
| Financial scams | 57 of 61 | 3 of 41 |
| Everyday SMS | no scams in this group | 24 of 558 |
| Telegram posts | 1,217 of 1,848 | 20 of 186 |
| Our own messages | 16 of 25 | 3 of 25 |

The link checker's rules were adjusted using BangalaBarta, so that row looks better than real use.

## Privacy

The database saves the time, the scores, the label and the scam type. It never saves the message,
link or phone number. Links are read as text and never opened.

## Deploy

`sh deploy/deploy.sh` (after `vercel login`). Vercel has no permanent disk, so the hosted dashboard
starts with the demo data and forgets new checks after a while. Run it locally to keep them.

## Data

[BangalaBarta](https://doi.org/10.17632/jfkfbw3gzh.3) (CC BY-NC-SA 4.0),
[Financial scams detection dataset](https://doi.org/10.17632/znsk27yk3h.2) (CC BY 4.0) and
[BTTC](https://doi.org/10.17632/5wrm959d6f.1) (CC BY 4.0). The model is trained on BangalaBarta
messages too. Do not open the links or call the numbers in the data files.

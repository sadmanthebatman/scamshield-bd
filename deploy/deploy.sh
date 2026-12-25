#!/bin/sh
# Puts the website and backend in one folder and deploys it to Vercel.
#   sh deploy/deploy.sh            production
#   sh deploy/deploy.sh --build    only prepare the folder
# The datasets are not uploaded. Log in first with: vercel login
set -e
cd "$(dirname "$0")/.."
OUT=deploy/.build
PROJECT=${VERCEL_PROJECT:-demo-visualize-project}
mkdir -p "$OUT/api" "$OUT/backend/app" "$OUT/abir_link_checker" "$OUT/mahamudul_data_and_rules"
rsync -a --delete --exclude node_modules --exclude .next --exclude .vercel --exclude '.env*' \
  --exclude /api --exclude /backend --exclude /abir_link_checker --exclude /mahamudul_data_and_rules \
  frontend/ "$OUT/"
rsync -a --delete --exclude __pycache__ backend/app/ "$OUT/backend/app/"
cp abir_link_checker/link_checker.py abir_link_checker/threat_report.py "$OUT/abir_link_checker/"
cp mahamudul_data_and_rules/message_rules.py mahamudul_data_and_rules/text_cleaner.py "$OUT/mahamudul_data_and_rules/"
cp deploy/index.py "$OUT/api/index.py"
cp deploy/vercel.json "$OUT/vercel.json"
grep -v uvicorn backend/requirements.txt > "$OUT/requirements.txt"
echo 3.12 > "$OUT/.python-version"
[ "$1" = "--build" ] && exit 0
cd "$OUT"
[ -d .vercel ] || vercel link --yes --project "$PROJECT"
vercel deploy --prod --yes

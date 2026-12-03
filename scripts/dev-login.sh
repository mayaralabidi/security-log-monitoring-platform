# Dev helper. Usage: . scripts/dev-login.sh <username>
# Asks for the password, logs in, and defines: ac <curl args> (curl with the session and CSRF token).
BASE=${BASE:-http://localhost:8000}
CJ=$(mktemp)
_u=${1:?username}
read -r -s -p "Password for $_u: " _p; echo
_t=$(curl -s -c "$CJ" "$BASE/login" | sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' | head -1)
curl -s -b "$CJ" -c "$CJ" -D "$CJ.h" -o /dev/null -w "login -> %{http_code}\n" \
  --data-urlencode "csrf_token=$_t" --data-urlencode "username=$_u" --data-urlencode "password=$_p" "$BASE/login"
unset _p
CSRF=$(curl -s -b "$CJ" "$BASE/" | sed -n 's/.*name="csrf-token" content="\([^"]*\)".*/\1/p' | head -1)
ac() { curl -s -b "$CJ" -H "X-CSRF-Token: $CSRF" "$@"; }

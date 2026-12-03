# Dev helper. Usage: . scripts/auth-lib.sh   then   login_as <user> <password>   then   req <curl args>
BASE=${BASE:-http://localhost:8000}
login_as() {
  J=$(mktemp); local t
  t=$(curl -s -c "$J" "$BASE/login" | sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' | head -1)
  curl -s -b "$J" -c "$J" -o /dev/null --data-urlencode "csrf_token=$t" --data-urlencode "username=$1" --data-urlencode "password=$2" "$BASE/login"
  T=$(curl -s -b "$J" "$BASE/" | sed -n 's/.*name="csrf-token" content="\([^"]*\)".*/\1/p' | head -1)
}
req() { curl -s -b "$J" -H "X-CSRF-Token: $T" "$@"; }

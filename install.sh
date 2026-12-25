#!/usr/bin/env bash
# claude-godmode installer — copies offensive-security skills into a Claude skills directory.
#
# Usage:
#   ./install.sh                                # interactive (asks for target)
#   ./install.sh --target ~/.claude/skills      # explicit target
#   ./install.sh --category web                 # one category only
#   ./install.sh --list                         # list categories + skill counts
#   ./install.sh --dry-run                      # show what would be copied
#
# Default target: ~/.claude/skills/godmode
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILLS_DIR="$SCRIPT_DIR/skills"
DEFAULT_TARGET="${HOME}/.claude/skills/godmode"

TARGET=""; CATEGORY=""; DRY_RUN=0; LIST_ONLY=0

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

list_categories() {
  echo "Available categories:"
  for d in "$SKILLS_DIR"/*/; do
    [ -d "$d" ] || continue
    name=$(basename "$d")
    count=$(find "$d" -name SKILL.md | wc -l | tr -d ' ')
    printf "  %-20s %s skill(s)\n" "$name" "$count"
  done
}

while [ $# -gt 0 ]; do
  case "$1" in
    --target)   TARGET="$2"; shift 2 ;;
    --category) CATEGORY="$2"; shift 2 ;;
    --dry-run)  DRY_RUN=1; shift ;;
    --list)     LIST_ONLY=1; shift ;;
    -h|--help)  usage 0 ;;
    *)          echo "Unknown option: $1" >&2; usage 1 ;;
  esac
done

[ "$LIST_ONLY" -eq 1 ] && { list_categories; exit 0; }
[ -d "$SKILLS_DIR" ] || { echo "Error: skills dir not found at $SKILLS_DIR" >&2; exit 1; }

if [ -z "$TARGET" ]; then
  if [ -t 0 ]; then read -r -p "Install target [$DEFAULT_TARGET]: " TARGET || true; fi
  TARGET="${TARGET:-$DEFAULT_TARGET}"
fi

if [ -n "$CATEGORY" ]; then
  [ -d "$SKILLS_DIR/$CATEGORY" ] || { echo "Error: category '$CATEGORY' not found." >&2; echo >&2; list_categories >&2; exit 1; }
  SOURCE="$SKILLS_DIR/$CATEGORY"; DEST="$TARGET/$CATEGORY"
else
  SOURCE="$SKILLS_DIR"; DEST="$TARGET"
fi

echo "Source:  $SOURCE"
echo "Target:  $DEST"
echo

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] would copy:"
  find "$SOURCE" -name SKILL.md | sed "s|^$SOURCE|  $DEST|"
  exit 0
fi

mkdir -p "$DEST"
if command -v rsync >/dev/null 2>&1; then
  rsync -a --info=stats1 "$SOURCE/" "$DEST/"
else
  cp -r "$SOURCE/." "$DEST/"
fi

skill_count=$(find "$DEST" -name SKILL.md | wc -l | tr -d ' ')
echo
echo "Installed $skill_count skill(s) to $DEST"
echo "Claude should auto-discover them on next session start."

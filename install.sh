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
# Default target: ~/.claude/skills (Claude Code loads ~/.claude/skills/<skill-name>/SKILL.md)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILLS_DIR="$SCRIPT_DIR/skills"
DEFAULT_TARGET="${HOME}/.claude/skills"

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
    --target)   [ $# -ge 2 ] || { echo "--target needs a path" >&2; exit 1; }; TARGET="$2"; shift 2 ;;
    --category) [ $# -ge 2 ] || { echo "--category needs a name" >&2; exit 1; }; CATEGORY="$2"; shift 2 ;;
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
  case "$CATEGORY" in */*|.*) echo "Error: invalid category '$CATEGORY'." >&2; exit 1 ;; esac
  [ -d "$SKILLS_DIR/$CATEGORY" ] || { echo "Error: category '$CATEGORY' not found." >&2; echo >&2; list_categories >&2; exit 1; }
  SOURCE="$SKILLS_DIR/$CATEGORY"
else
  SOURCE="$SKILLS_DIR"
fi

echo "Source:  $SOURCE"
echo "Target:  $TARGET  (one folder per skill: $TARGET/<skill-name>/SKILL.md)"
echo

[ "$DRY_RUN" -eq 1 ] || mkdir -p "$TARGET"
count=0
while IFS= read -r skill_md; do
  skill_dir="$(dirname "$skill_md")"
  name="$(basename "$skill_dir")"
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "  would copy $name -> $TARGET/$name"
  else
    rm -rf -- "${TARGET:?}/$name"
    cp -R -- "$skill_dir" "$TARGET/$name"
  fi
  count=$((count + 1))
done < <(find "$SOURCE" -name SKILL.md | sort)

echo
[ "$DRY_RUN" -eq 1 ] && prefix="[dry-run] " || prefix=""
echo "${prefix}Processed $count skill(s) into $TARGET"
echo "Run /skills in Claude Code to confirm they are listed."

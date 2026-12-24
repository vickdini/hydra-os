#!/bin/bash
# w27-c "ovlpivot" phase: the overlay unit test, then the thread pivot test, in one boot.
URL=$1
for p in overlay pivot; do curl -sf "$URL/$p.sh" -o /tmp/$p.sh && bash /tmp/$p.sh "$URL"; done

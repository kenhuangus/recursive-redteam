@echo off
wsl bash -lc "cd /mnt/c/Users/kenhu/gautlet/redteam-system && python3 -u self_improve.py >> logs/self_improve_run2.log 2>&1"

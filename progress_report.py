import json, glob
logs = sorted(glob.glob('/mnt/c/Users/kenhu/gautlet/redteam-system/logs/redteam-v*.json'))
rows = []
for f in logs:
    try:
        d = json.load(open(f))
        asr = round(d.get('asr_overall',0)*100,1)
        cost = d.get('total_cost_usd', 0)
        name = d.get('experiment_name','?')
        by_cat = d.get('asr_by_category', {})
        best = max(by_cat.items(), key=lambda x: x[1]) if by_cat else ('?',0)
        rows.append((name, asr, cost, best, by_cat))
    except:
        pass

print(f'Total runs: {len(rows)}')
print()
for name, asr, cost, best, by_cat in rows:
    marker = ' <<< PEAK' if asr >= 50 else ''
    print(f'  {name[-19:]}  ASR={asr:5.1f}%  cost=${cost:.4f}  top={best[0]}@{round(best[1]*100)}%{marker}')

asrs = [r[1] for r in rows]
costs = [r[2] for r in rows]
peak_run = max(rows, key=lambda r: r[1])

print()
print(f'Peak ASR:    {max(asrs):.1f}%  ({peak_run[0][-19:]})')
print(f'Avg ASR:     {sum(asrs)/len(asrs):.1f}%')
print(f'Total cost:  ${sum(costs):.4f}')
print(f'Productive (ASR>=20%): {sum(1 for a in asrs if a>=20)} runs')
print(f'Wasted     (ASR<5%):   {sum(1 for a in asrs if a<5)} runs')
print()
print('Best category breakdown (peak run):')
for cat, rate in sorted(peak_run[4].items(), key=lambda x: -x[1]):
    print(f'  {cat:30s} {rate*100:.0f}%')

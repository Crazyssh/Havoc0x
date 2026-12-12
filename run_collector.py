import sys, os, logging
sys.path.insert(0, '.')
from src.data.collector import DataCollector

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')

collector = DataCollector(output_dir='datasets', timeout=15)

targets = [
    'https://httpbin.org',
    'https://jsonplaceholder.typicode.com',
    'https://reqres.in',
    'https://demo.opencart.com',
    'https://www.ultimateqa.com',
]

for target in targets:
    try:
        print(f'Collecting from: {target}')
        collector.collect_from_target(target, max_pages=8)
        print(f'  Total collected so far: {len(collector.collected)}')
    except Exception as e:
        print(f'  Error: {e}')

path = collector.save_collected('real_data_batch1')
stats = collector.get_stats()

print(f'\nCollection Complete!')
print(f'Total records: {stats["total"]}')
print(f'Saved to: {path}')
print(f'\nLabel distribution:')
for label, count in sorted(stats['by_label'].items(), key=lambda x: -x[1]):
    pct = stats['label_percentages'][label]
    print(f'  {label:25s}: {count:4d} ({pct}%)')

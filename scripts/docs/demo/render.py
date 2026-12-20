"""Render recorded panes as one GIF: python3 render.py <cast directory> <output.gif>

Needs agg, ffmpeg, and ImageMagick.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

WIDTH_IN_FONT_SIZES = 2240  # Columns times font size: every GIF is about 1370 px wide.
FPS = 12
BACKGROUND = '0f1419'
BAR = '1c232c'
BAR_HEIGHT = 36
HOLD = 2.5  # Seconds to keep the last frame before the loop restarts.
# Background, foreground, then the 8 normal and 8 bright ANSI colors.
THEME = ','.join([
    BACKGROUND, 'd5dae1',
    '3a4350', 'f2777a', '8fc77b', 'ff8a3d', '6cb2eb', 'c594c5', '5fc9c4', 'd5dae1',
    '76808f', 'ff8e90', 'a8dd95', 'ffb454', '8ecbff', 'dcb0dc', '84e0db', 'ffffff',
])


def run(*command):
    subprocess.run([str(part) for part in command], check=True)


def title_bar(title, width, path):
    dots = [f'fill #{color} circle {20 + 20 * i},18 {20 + 20 * i},24'
            for i, color in enumerate(('ff5f57', 'febc2e', '28c840'))]
    run('magick', '-size', f'{width}x{BAR_HEIGHT}', f'xc:#{BAR}', '-draw', ' '.join(dots),
        '-font', '/System/Library/Fonts/Menlo.ttc', '-pointsize', 16, '-fill', '#a3adba', '-gravity', 'center',
        '-annotate', '0', title, path)


def main(source, output):
    casts = sorted(Path(source).glob('pane*.cast'))
    headers = [json.loads(cast.open(encoding='utf-8').readline()) for cast in casts]
    total = headers[0]['duration'] + HOLD
    with tempfile.TemporaryDirectory() as temp:
        inputs, filters, labels = [], [], []
        for number, (cast, header) in enumerate(zip(casts, headers)):
            font_size = round(WIDTH_IN_FONT_SIZES / header['width'])
            gif, bar = Path(temp, f'{number}.gif'), Path(temp, f'{number}.png')
            run('agg', '--quiet', '--theme', THEME, '--font-family', 'Menlo', '--font-size', font_size,
                '--fps-cap', FPS, '--idle-time-limit', 600, '--last-frame-duration', 0.1, cast, gif)
            width = subprocess.check_output(
                ['magick', 'identify', '-format', '%w', f'{gif}[0]'], text=True)
            title_bar(header['title'], width, bar)
            inputs += ['-loop', '1', '-i', bar, '-ignore_loop', '1', '-i', gif]
            filters.append(f'[{2 * number}]fps={FPS}[b{number}]')
            filters.append(f'[{2 * number + 1}]fps={FPS},tpad=stop=-1:stop_mode=clone[g{number}]')
            labels += [f'[b{number}]', f'[g{number}]']
        filters.append(f'{"".join(labels)}vstack=inputs={len(labels)},trim=duration={total},split[x][y]')
        filters.append('[x]palettegen=max_colors=96:stats_mode=full[p]')
        filters.append('[y][p]paletteuse=dither=none:diff_mode=rectangle')
        run('ffmpeg', '-nostdin', '-v', 'error', '-y', *inputs, '-filter_complex', ';'.join(filters), output)


if __name__ == '__main__':
    main(*sys.argv[1:3])

"""Record the terminal sessions behind the docs GIFs, from a scenario file.

    python3 record.py <scenario> <output directory>

A scenario opens one or two real shells and types into them. Each shell is
saved as an asciicast (pane0.cast, pane1.cast) sharing one clock, which
render.py turns into a GIF. Only the standard library is used, so the script
also runs on the machine being recorded. Scenario lines:

    pane <cols> <rows> <title> :: <command>   open a shell
    show                                      start recording on cleared screens
    show as-is                                start recording with the screens as they are
    <pane> type <text>                        type a line, then Enter
    <pane> key <c|l>                          press Ctrl plus the letter
    <pane> wait <regex>                       wait for new output that matches
    sleep <seconds>
    hide                                      stop recording, for cleanup

Set DEMO_MASK=real=fake to replace a private name in the recording. Both sides
must have the same length, so cursor positions stay valid.
"""
import fcntl
import json
import os
import pty
import re
import select
import signal
import struct
import sys
import termios
import time
from pathlib import Path

TIMEOUT = 60
KEY_DELAY = 0.035


class Pane:
    def __init__(self, cols, rows, title, command):
        self.cols, self.rows, self.title = cols, rows, title
        self.events, self.unseen = [], ''
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execvp('/bin/sh', ['/bin/sh', '-c', 'exec ' + command])
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))

    def send(self, text):
        os.write(self.fd, text.encode())


class Recorder:
    def __init__(self):
        self.panes = []
        self.start = None
        self.end = None

    def pump(self, seconds):
        """Collect output from every pane for a while."""
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            ready, _, _ = select.select([p.fd for p in self.panes], [], [], left)
            for pane in self.panes:
                if pane.fd not in ready:
                    continue
                data = os.read(pane.fd, 65536).decode('utf-8', 'replace')
                at = time.monotonic() - self.start if self.start else 0.0
                if self.end is None:
                    pane.events.append((at, data))
                pane.unseen += data

    def wait(self, pane, pattern):
        deadline = time.monotonic() + TIMEOUT
        while True:
            # Match on plain text: colors split words in the raw output.
            plain = re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', pane.unseen)
            if re.search(pattern, plain):
                pane.unseen = ''
                return
            if time.monotonic() > deadline:
                sys.exit(f'timeout waiting for {pattern!r}, last output:\n{plain[-2000:]}')
            self.pump(0.1)

    def show(self, clear):
        if clear:
            for pane in self.panes:
                pane.events, pane.unseen = [], ''
                pane.send('\x0c')
            self.pump(0.8)
        self.start = time.monotonic()

    def run(self, line):
        verb, _, rest = line.partition(' ')
        if verb == 'pane':
            spec, command = rest.split(' :: ', 1)
            cols, rows, title = spec.split(' ', 2)
            self.panes.append(Pane(int(cols), int(rows), title, command))
        elif verb == 'show':
            self.show(clear=rest != 'as-is')
        elif verb == 'hide':
            self.end = time.monotonic() - self.start
        elif verb == 'sleep':
            self.pump(float(rest))
        else:
            pane = self.panes[int(verb)]
            action, _, text = rest.partition(' ')
            if action == 'type':
                pane.unseen = ''
                for char in text:
                    pane.send(char)
                    self.pump(KEY_DELAY)
                self.pump(0.35)
                pane.send('\r')
            elif action == 'key':
                pane.send(chr(ord(text) & 0x1F))
            elif action == 'wait':
                self.wait(pane, text)
            else:
                sys.exit(f'unknown action: {line}')

    def save(self, directory):
        directory.mkdir(parents=True, exist_ok=True)
        end = self.end or time.monotonic() - self.start
        real, _, fake = os.environ.get('DEMO_MASK', '').partition('=')
        if len(real) != len(fake):
            sys.exit('DEMO_MASK: both names must have the same length')
        for number, pane in enumerate(self.panes):
            header = {'version': 2, 'width': pane.cols, 'height': pane.rows, 'title': pane.title, 'duration': end}
            lines = [header] + [[round(at, 3), 'o', data] for at, data in pane.events]
            path = directory / f'pane{number}.cast'
            text = ''.join(json.dumps(line) + '\n' for line in lines)
            path.write_text(text.replace(real, fake) if real else text, encoding='utf-8')


def main(scenario, output):
    recorder = Recorder()
    try:
        for line in Path(scenario).read_text(encoding='utf-8').splitlines():
            if line.strip() and not line.startswith('#'):
                recorder.run(line)
        recorder.save(Path(output))
    finally:
        for pane in recorder.panes:
            os.kill(pane.pid, signal.SIGHUP)


if __name__ == '__main__':
    main(*sys.argv[1:3])

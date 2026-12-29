"""Line editing and output for one simulated session, shared by SSH and Telnet."""

from __future__ import annotations

import asyncio
from collections.abc import Callable


class Closed(Exception):
    pass


class Console:
    def __init__(self, write: Callable[[str], None], close: Callable[[], None]):
        self._write, self._close = write, close
        self._in = ""
        self._event = asyncio.Event()
        self.closed = False
        self.after_cr = False
        self.delay = 0.0
        self.chunk = 0

    def feed(self, text: str) -> None:
        self._in += text
        self._event.set()

    def eof(self) -> None:
        self.closed = True
        self._event.set()

    def write(self, text: str) -> None:
        if not self.closed:
            self._write(text.replace("\r\n", "\n").replace("\n", "\r\n"))

    async def write_out(self, text: str) -> None:
        """Bulk output. Slow devices trickle."""
        if not self.delay:
            for i in range(0, len(text), 32768):
                self.write(text[i : i + 32768])
                await asyncio.sleep(0)
            return
        size = self.chunk or 200
        for i in range(0, len(text), size):
            if self.closed:
                raise Closed
            self.write(text[i : i + size])
            await asyncio.sleep(self.delay)

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self._event.set()
            self._close()

    async def key(self) -> str:
        while not self._in:
            if self.closed:
                raise Closed
            self._event.clear()
            await self._event.wait()
        ch, self._in = self._in[0], self._in[1:]
        if ch == "\n" and self.after_cr:
            self.after_cr = False
            return await self.key()
        self.after_cr = ch == "\r"
        return ch

    async def readline(self, prompt: str = "", echo: bool = True) -> str:
        """Returns the typed line. Ctrl-C returns '\\x03', Ctrl-Z returns '\\x1a'."""
        self.write(prompt)
        line = ""
        while True:
            ch = await self.key()
            if ch in "\r\n":
                self.write("\n")
                return line
            if ch in "\x7f\b":
                if line:
                    line = line[:-1]
                    if echo:
                        self.write("\b \b")
            elif ch in "\x03\x1a":
                self.write("^C\n" if ch == "\x03" else "^Z\n")
                return ch
            elif ch == "\x04":
                return ch
            elif ch == "\x15":
                if echo:
                    self.write("\b \b" * len(line))
                line = ""
            elif ch >= " ":
                # Take the rest of a pasted run in one go.
                run = ch
                n = 0
                while n < len(self._in) and self._in[n] >= " " and self._in[n] != "\x7f":
                    n += 1
                run += self._in[:n]
                self._in = self._in[n:]
                line += run
                if echo:
                    self.write(run)

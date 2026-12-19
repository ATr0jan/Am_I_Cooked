"""Terminal presentation for the AIC utility."""

import os
import sys
import time


FIRE_FRAMES = [
    r"""                         FIRE!
                  ##       ###       ##
             ##  ####  ##  #####  ##  ####
            ### ##### ### ####### ### #####
          ####  ####  ####  ####  ####  ####
         ##### ###### #### ###### ###### #####
        ###### ###### ###### #### ###### ######""",
    r"""                         FIRE!
                 ###      ##       ###
            #### ##### ## #### ## ##### ####
           ##### ####### ####### ####### #####
         ######  ####  ######  ####  ####  ######
        ####### ###### #### ###### ###### #######
       ###### ###### ###### #### ###### ###### ######""",
    r"""                         FIRE!
                   ##      ####      ##
              ##  ###  ##  ####  ##  ###  ##
             #### #### ### #### ### #### ####
           #####  ####  ######  ####  ####  #####
          ###### ###### #### ###### ###### ######
         ####### ###### ###### #### ###### ###### #######""",
]


def render_header(frame: int = 0, color: bool = True) -> str:
    fire = FIRE_FRAMES[frame % len(FIRE_FRAMES)]
    orange = "\033[38;5;208m" if color else ""
    red = "\033[31m" if color else ""
    yellow = "\033[33m" if color else ""
    reset = "\033[0m" if color else ""
    return f"""{orange}{fire}

              ___________________________
             /                           \\
            /_____________________________\\
            |                             |
            |            {red}A I C{orange}            |
            |_____________________________|
            |   |   |   |   |   |   |     |
            |___|___|___|___|___|___|_____|
              O                         O
             /___________________________\\

       {yellow}fire warning : combustible package{orange}
                 {red}ASSESS THIS!{orange}
{reset}Am I Cooked? - authorized security assessment\n"""


def animate_header(duration: float = 0.7) -> None:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        print(render_header(color=False))
        return
    frames = max(1, int(duration / 0.12))
    for frame in range(frames):
        if frame:
            print("\033[2J\033[H", end="")
        print(render_header(frame), end="")
        time.sleep(0.12)


def print_header() -> None:
    print(render_header(color=bool(sys.stdout.isatty() and not os.environ.get("NO_COLOR"))))

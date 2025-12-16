from colorama import Fore, Style, init
init(autoreset=True)

def msg_green(text: str) -> None:
    print(Fore.GREEN + text + Style.RESET_ALL)

def debug_yellow(text: str) -> None:
    print(Fore.YELLOW + f"[DEBUG] {text}" + Style.RESET_ALL)

def err_red(text: str) -> None:
    print(Fore.RED + text + Style.RESET_ALL)

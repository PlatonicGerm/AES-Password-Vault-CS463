# Command-line interface for the AES password vault.

import argparse
import getpass # https://docs.python.org/3/library/getpass.html
import sys
import os

from vault import (
    create_empty_vault,
    load_vault,
    save_vault,
    VaultError,
)

script = os.path.basename(sys.argv[0]) # Use the script's file name for the examples

class FriendlyArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        if "arguments are required" in message:
            sys.stderr.write(
                f"\nNo command provided.\n"
                f"Try `python {script} -h` for help.\n\n"
            )
        else:
            sys.stderr.write(f"\nError: {message}\n\n")

        self.print_help()
        sys.exit(2)

def prompt_master_password(confirm=False):
    """Prompt user for master password. Duh"""

    pw = getpass.getpass("Master password: ")
    if confirm:
        pw2 = getpass.getpass("Confirm password: ")
        if pw != pw2:
            print("Passwords do not match.")
            sys.exit(1)
    return pw

def prompt_entry():
    """Prompt user for details of a new entry."""

    name = input("Entry name: ")
    username = input("Username: ")
    password = getpass.getpass("Password: ")
    notes = input("Notes (optional): ")
    return {
        "name": name,
        "username": username,
        "password": password,
        "notes": notes,
    }


# --- Args implementations ------------------------------------------------------------------


def cmd_init(args):
    pw = prompt_master_password(confirm=True)
    vault = create_empty_vault()
    save_vault(args.vault, pw, vault)
    print(f"Created new vault at '{args.vault}'")


def cmd_list(args):
    pw = prompt_master_password()
    try:
        vault = load_vault(args.vault, pw)
    except VaultError as e:
        print(f"Error: {e}")
        sys.exit(1)

    accounts = vault.get("accounts", [])
    if not accounts:
        print("Vault is empty.")
        return

    print("Stored entries:")
    for acc in accounts:
        print(f" - {acc['name']}")


def cmd_show(args):
    pw = prompt_master_password()
    try:
        vault = load_vault(args.vault, pw)
    except VaultError as e:
        print(f"Error: {e}")
        sys.exit(1)

    name = args.name.lower()
    for acc in vault.get("accounts", []):
        if acc["name"].lower() == name:
            print(f"Name: {acc['name']}")
            print(f"Username: {acc['username']}")
            print(f"Password: {acc['password']}")
            print(f"Notes: {acc.get('notes','')}")
            return

    print(f"No entry named '{args.name}' found.")


def cmd_add(args):
    pw = prompt_master_password()
    try:
        vault = load_vault(args.vault, pw)
    except VaultError as e:
        print(f"Error: {e}")
        sys.exit(1)

    entry = prompt_entry()
    vault["accounts"].append(entry)
    save_vault(args.vault, pw, vault)
    print(f"Added entry '{entry['name']}'.")


def cmd_remove(args):
    pw = prompt_master_password()
    try:
        vault = load_vault(args.vault, pw)
    except VaultError as e:
        print(f"Error: {e}")
        sys.exit(1)

    name = args.name.lower()   # comparison using .lower() to remove case-sensitivity
    accounts = vault.get("accounts", [])
    new_accounts = [acc for acc in accounts if acc["name"].lower() != name]

    if len(new_accounts) == len(accounts):
        print(f"No entry named '{args.name}' found.")
        return

    vault["accounts"] = new_accounts
    save_vault(args.vault, pw, vault)
    print(f"Entry '{args.name}' removed.")


def cmd_change_password(args):
    old_pw = prompt_master_password()
    try:
        vault = load_vault(args.vault, old_pw)
    except VaultError as e:
        print(f"Error: {e}")
        sys.exit(1)

    new_pw = prompt_master_password(confirm=True)
    save_vault(args.vault, new_pw, vault)
    print("Master password updated.")


# --- Parser ---------------------------------------------------------

def build_parser():
    parser = FriendlyArgumentParser(
        description="AES Password Vault (manual AES-128 + CBC mode)",
        epilog=(
            f"Examples:\n"
            f"  {script} init myvault\n"
            f"  {script} add myvault\n"
            f"  {script} list myvault\n"
            f"  {script} show deviantART myvault\n"
            f"  {script} remove deviantART myvault\n"
            f"  {script} chpwd myvault\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    sub = parser.add_subparsers(
        title="Commands",
        dest="cmd",
        metavar=""
    )
    sub.required = True

    # init
    p = sub.add_parser("init", help="Create a new vault")
    p.add_argument("vault", help="Path to vault file")
    p.set_defaults(func=cmd_init)

    # list
    p = sub.add_parser("list", help="List all entries in the vault")
    p.add_argument("vault", help="Path to vault file")
    p.set_defaults(func=cmd_list)

    # show
    p = sub.add_parser("show", help="Show a specific entry")
    p.add_argument("name", help="Entry name")
    p.add_argument("vault", help="Path to vault file")
    p.set_defaults(func=cmd_show)

    # add
    p = sub.add_parser("add", help="Add a new entry")
    p.add_argument("vault", help="Path to vault file")
    p.set_defaults(func=cmd_add)

    # remove
    p = sub.add_parser("remove", help="Remove an entry")
    p.add_argument("name", help="Entry name to remove")
    p.add_argument("vault", help="Path to vault file")
    p.set_defaults(func=cmd_remove)

    # change-password
    p = sub.add_parser("chpwd", help="Change the master password")
    p.add_argument("vault", help="Path to vault file")
    p.set_defaults(func=cmd_change_password)

    return parser


# --- Main -------------------------------------------------------------------

def main():
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

import json, csv
import helper
from logger import Logger
from rich import print

'''def main():
    path_arg, format_arg, output_file_arg = helper.get_arguments()
    if format_arg == None and path_arg == None and output_file_arg == None:
        raise Exception("Please Provide Arguements to run scanner. Use -h or --help for help menu.")

    print("[bold white]=======================================")
    print("[bold cyan]Welcome to the CLI Vunerability Scanner.")
    print("[bold white]=======================================")
    print("\n")
    
    new_logger = Logger(output_file_arg)

    if path_arg:
        print(f"Searching files in the {path_arg} directory.")
        vunerability_list = helper.check_directory(path_arg, new_logger)

    if format_arg:
        if format_arg.lower() == "json" or format_arg.lower() == "csv":
            if format_arg == "json":
                with open('data.json','w') as f:
                    json.dump(vunerability_list, f, indent=4)
            elif format_arg == "csv":
                pass
        else:
            raise Exception("Invalid Format Argument Specified. Please choose json or csv.")


main()'''
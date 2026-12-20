import json, csv
import logger, helper

def main():
    path_arg, format_arg, output_file_arg = helper.get_arguments()
    if format_arg == None and path_arg == None and output_file_arg == None:
        raise Exception("Please Provide Arguements to run scanner. Use -h or --help for help menu.")

    new_logger = logger.instantiate_logger(output_file_arg)

    if format_arg:
        if format_arg.lower() == "json" or format_arg.lower() == "csv":
            print("Output1:", format_arg)
        else:
            raise Exception("Invalid Format Argument Specified. Please choose json or csv.")

    if path_arg:
        vunerability_list = helper.check_directory(path_arg, new_logger)
        if format_arg == "json":
            with open('data.json','w') as f:
                json.dump(vunerability_list, f, indent=4)


main()
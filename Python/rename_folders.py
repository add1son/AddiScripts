import os
from datetime import datetime
from pathlib import Path

def append_day_of_week_to_folders(target_directory: str) -> None:
    """
    Scans a directory for folders matching the 'YYYY-MM-DD' format shown in 
    image_9619bf.png and appends the corresponding day of the week to their names.
    """
    target_path = Path(target_directory)
    
    if not target_path.is_dir():
        print(f"[!] Error: The directory '{target_directory}' does not exist.")
        return

    renamed_count = 0

    for folder_path in target_path.iterdir():
        if folder_path.is_dir():
            folder_name = folder_path.name
            
            # Skip folders that already have the day appended
            if " - " in folder_name:
                continue
                
            try:
                # Parse the date; this implicitly filters out folders that don't match the format
                folder_date = datetime.strptime(folder_name, '%Y-%m-%d')
                
                # Extract the full weekday name (e.g., 'Monday')
                day_of_week = folder_date.strftime('%A')
                
                # Construct the new folder name (e.g., '2026-06-29 - Monday')
                new_folder_name = f"{folder_name} - {day_of_week}"
                new_folder_path = target_path / new_folder_name
                
                # Execute the rename operation
                folder_path.rename(new_folder_path)
                print(f"[+] Renamed: {folder_name} -> {new_folder_name}")
                renamed_count += 1
                
            except ValueError:
                # Silently skip folders that do not match the expected YYYY-MM-DD date format
                continue
            except Exception as e:
                print(f"[-] Failed to rename {folder_name}: {e}")

    print(f"\nOperation complete. Successfully renamed {renamed_count} folders.")

if __name__ == "__main__":
    # Update this path to the directory containing the date-formatted folders
     TARGET_MEDIA_FOLDER = r"C:\Temp"
    
    append_day_of_week_to_folders(TARGET_MEDIA_FOLDER)
import pandas as pd
import os

EXPORT_FOLDER = "exports"

os.makedirs(EXPORT_FOLDER, exist_ok=True)


def export_csv(scans):

    data = []

    for scan in scans:

        data.append({

            "ID": scan.id,

            "Filename": scan.filename,

            "Total Packets": scan.total_packets,

            "Normal Packets": scan.normal_packets,

            "Attack Packets": scan.attack_packets,

            "Attack %": scan.attack_percentage,

            "Risk": scan.risk,

            "Date": scan.upload_date

        })

    df = pd.DataFrame(data)

    filename = os.path.join(EXPORT_FOLDER, "Scan_History.csv")

    df.to_csv(filename, index=False)

    return filename


def export_excel(scans):

    data = []

    for scan in scans:

        data.append({

            "ID": scan.id,

            "Filename": scan.filename,

            "Total Packets": scan.total_packets,

            "Normal Packets": scan.normal_packets,

            "Attack Packets": scan.attack_packets,

            "Attack %": scan.attack_percentage,

            "Risk": scan.risk,

            "Date": scan.upload_date

        })

    df = pd.DataFrame(data)

    filename = os.path.join(EXPORT_FOLDER, "Scan_History.xlsx")

    df.to_excel(filename, index=False)

    return filename
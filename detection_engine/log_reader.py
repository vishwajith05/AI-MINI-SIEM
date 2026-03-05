import pandas as pd

def load_logs(path):
    df = pd.read_csv(path)
    
    # Convert timestamp to datetime format
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    
    # Sort logs by time
    df = df.sort_values(by="timestamp")
    
    return df


if __name__ == "__main__":
    df = load_logs("../data/sample_logs.csv")
    print(df)
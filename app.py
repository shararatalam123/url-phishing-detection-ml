import pandas as pd
import numpy as np
import mysql.connector
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})

# MySQL Database Configuration
db_config = {
    "host": "localhost",
    "user": "root",  # Change this to your MySQL username
    "password": "SHArarat1234@",   # Change this to your MySQL password
    "database": "phishing_db"
}

# Read CSV File
csv_file = "phishing.csv"
df = pd.read_csv(csv_file)

# Print column names for debugging
print("CSV Columns before renaming:", df.columns.tolist())

# Rename columns if necessary
df.rename(columns={"n-hyphens": "n_hyphens", "n_hypens": "n_hyphens"}, inplace=True)

# Print column names after renaming
print("CSV Columns after renaming:", df.columns.tolist())

# Ensure all required columns exist
required_columns = ["url_length", "n_dots", "n_hyphens", "n_underline", "n_slash", "n_questionmark",
                    "n_equal", "n_at", "n_and", "n_exclamation", "n_space", "n_tilde", "n_comma", 
                    "n_plus", "n_asterisk", "n_hastag", "n_dollar", "n_percent", "n_redirection", "phishing"]

missing_columns = [col for col in required_columns if col not in df.columns]
if missing_columns:
    print(f"Warning: Missing columns in CSV: {missing_columns}")
    exit()

# Convert all numerical values to Python native types to avoid MySQL errors
df = df.astype(object)
for col in required_columns:
    if np.issubdtype(df[col].dtype, np.integer):
        df[col] = df[col].astype(int)
    elif np.issubdtype(df[col].dtype, np.floating):
        df[col] = df[col].astype(float)

# Replace NaN with None for MySQL compatibility
df = df.where(pd.notna(df), None)

# Connect to MySQL
conn = None
cursor = None

try:
    conn = mysql.connector.connect(**db_config)
    cursor = conn.cursor()
    
    # Insert data into MySQL
    for _, row in df.iterrows():
        cursor.execute(
            """
            INSERT INTO phishing_data (
                url_length, n_dots, n_hyphens, n_underline, n_slash, n_questionmark,
                n_equal, n_at, n_and, n_exclamation, n_space, n_tilde, n_comma, 
                n_plus, n_asterisk, n_hastag, n_dollar, n_percent, n_redirection, phishing
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            tuple(row[col] if not isinstance(row[col], np.generic) else row[col].item() for col in required_columns)
        )

    conn.commit()
    print("Data successfully inserted into MySQL.")

except mysql.connector.Error as err:
    print(f"MySQL Error: {err}")

finally:
    if cursor:
        cursor.close()
    if conn:
        conn.close()

# Flask route to retrieve data from MySQL
@app.route('/phishing-data', methods=['GET'])
def get_phishing_data():
    try:
        conn = mysql.connector.connect(**db_config)
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT * FROM phishing_data LIMIT 10")  # Fetch first 10 rows
        data = cursor.fetchall()
        return jsonify(data)
    except mysql.connector.Error as err:
        return jsonify({"error": str(err)})
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()

# Flask route to check URL
@app.route('/check', methods=['POST'])
def check_url():
    try:
        data = request.get_json()
        if not data or "url" not in data:
            return jsonify({"error": "Invalid input"}), 400

        url = data["url"].lower()
        suspicious_keywords = ['login', 'verify', 'banking', 'secure', 'update', 'confirm', 'account']
        score = 100
        reasons = []

        if any(keyword in url for keyword in suspicious_keywords):
            reasons.append("URL contains suspicious keywords")
            score -= 30

        if url.startswith("http://"):
            reasons.append("URL uses insecure HTTP")
            score -= 20

        # Check if the URL is in the database
        try:
            conn = mysql.connector.connect(**db_config)
            cursor = conn.cursor()
            cursor.execute("SELECT phishing FROM phishing_data WHERE url_length = %s", (len(url),))
            result = cursor.fetchone()
            if result and result[0] == 1:
                reasons.append("URL matches known phishing pattern")
                score -= 50
        except mysql.connector.Error as err:
            print(f"MySQL Lookup Error: {err}")
        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()

        is_safe = score > 70

        return jsonify({
            "safe": is_safe,
            "score": max(0, score),
            "reasons": reasons if reasons else ["No suspicious patterns detected"]
        })
    except Exception as e:
        print(f"Error processing request: {e}")
        return jsonify({"error": str(e)}), 500

# Serve the frontend
@app.route('/')
def index():
    return render_template('index.html')

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0')

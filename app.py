import streamlit as st
import requests
import openai
from bs4 import BeautifulSoup
from urllib.parse import urlparse
import re
import email
from email import policy

# --- Page Configuration ---
st.set_page_config(
    page_title="Phishing Detector",
    page_icon="🛡️",
    layout="centered",
)

# --- OpenAI API Key Setup ---
# Load the API key from Streamlit's secrets management
try:
    openai.api_key = st.secrets["OPENAI_API_KEY"]
except KeyError:
    st.error("OpenAI API key not found. Please add it to your secrets.toml file.")
    st.stop()

# --- URL Feature Extraction Function (for Tab 1) ---
def extract_features(url):
    """
    Extracts various features from a given URL and its content.
    """
    features = {}
    try:
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'}
        response = requests.get(url, timeout=10, headers=headers)
        response.raise_for_status()
        
        soup = BeautifulSoup(response.text, 'html.parser')
        parsed_url = urlparse(url)

        features['url_length'] = len(url)
        features['hostname_length'] = len(parsed_url.netloc)
        features['path_length'] = len(parsed_url.path)
        features['has_https'] = 1 if parsed_url.scheme == 'https' else 0
        features['has_at_symbol'] = 1 if "@" in url else 0
        features['has_double_slash'] = 1 if "//" in parsed_url.path else 0
        features['body_length'] = len(response.text)
        features['num_links'] = len(soup.find_all('a'))
        features['num_forms'] = len(soup.find_all('form'))
        features['page_title'] = soup.title.string.strip() if soup.title and soup.title.string else "No Title Found"
        features['page_text'] = ' '.join(soup.get_text().split())

        return features

    except requests.exceptions.ConnectionError as e:
        if "Failed to resolve" in str(e) or "nodename nor servname provided" in str(e):
            st.error(f"DNS Resolution Error: The domain name '{urlparse(url).hostname}' could not be found. This is a strong indicator of a non-existent or malicious site.")
        else:
            st.error(f"Connection Error: Could not connect to the URL. It may be offline or blocking requests.")
        return None
    except requests.exceptions.RequestException as e:
        st.error(f"Could not retrieve the URL. Error: {e}")
        return None
    except Exception as e:
        st.error(f"An unexpected error occurred during feature extraction: {e}")
        return None

# --- OpenAI URL Prediction Function (for Tab 1) ---
def get_openai_prediction(features):
    """
    Uses OpenAI to classify a website as phishing or legitimate.
    """
    if not features:
        return "Could not analyze due to feature extraction failure."

    prompt_features = (
        f"URL Length: {features.get('url_length', 'N/A')}\n"
        f"Hostname Length: {features.get('hostname_length', 'N/A')}\n"
        f"Uses HTTPS: {'Yes' if features.get('has_https', 0) == 1 else 'No'}\n"
        f"Contains '@' Symbol: {'Yes' if features.get('has_at_symbol', 0) == 1 else 'No'}\n"
        f"Number of Links: {features.get('num_links', 'N/A')}\n"
        f"Number of Forms: {features.get('num_forms', 'N/A')}\n"
        f"Page Title: {features.get('page_title', 'N/A')}\n"
        f"Page Text Snippet: {features.get('page_text', '')[:1500]}..."
    )
    try:
        client = openai.OpenAI(api_key=openai.api_key)
        response = client.chat.completions.create(
            model="gpt-3.5-turbo",
            messages=[
                {"role": "system", "content": "You are an expert in cybersecurity. Classify a website as 'Phishing' or 'Legitimate' based on its features. Provide only the single-word classification."},
                {"role": "user", "content": f"Based on the following website data, is this a phishing website? \n\n{prompt_features}"}
            ],
            max_tokens=5,
            temperature=0.0,
        )
        return response.choices[0].message.content.strip()
    except openai.APIError as e:
        st.error(f"OpenAI API error: {e}")
        return "Analysis failed."
    except Exception as e:
        st.error(f"An unexpected error occurred: {e}")
        return "Analysis failed."


# --- NEW: Email Feature Extraction Function (for Tab 2) ---
def extract_email_features(email_content):
    """
    Extracts key features from the raw source of an email.
    """
    features = {}
    try:
        msg = email.message_from_string(email_content, policy=policy.default)
        
        # 1. Header Analysis
        features['subject'] = msg.get('Subject', 'N/A')
        features['from'] = msg.get('From', 'N/A')
        features['to'] = msg.get('To', 'N/A')
        features['return_path'] = msg.get('Return-Path', 'N/A')
        features['reply_to'] = msg.get('Reply-To', 'N/A')
        
        # Check for mismatches
        from_domain = re.search(r'@([\w.-]+)', features['from']).group(1) if '@' in features['from'] else None
        return_path_domain = re.search(r'@([\w.-]+)', features['return_path']).group(1) if '@' in features['return_path'] else None
        features['domain_mismatch'] = 'Yes' if from_domain and return_path_domain and from_domain.lower() != return_path_domain.lower() else 'No'

        # Check Authentication Results (SPF, DKIM, DMARC)
        auth_results = msg.get('Authentication-Results', '')
        features['spf_status'] = 'pass' if 'spf=pass' in auth_results.lower() else ('fail' if 'spf=fail' in auth_results.lower() else 'not found')
        features['dkim_status'] = 'pass' if 'dkim=pass' in auth_results.lower() else ('fail' if 'dkim=fail' in auth_results.lower() else 'not found')
        features['dmarc_status'] = 'pass' if 'dmarc=pass' in auth_results.lower() else ('fail' if 'dmarc=fail' in auth_results.lower() else 'not found')
        
        # 2. Body Analysis
        body = ""
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == "text/plain":
                    body += part.get_payload(decode=True).decode(errors='ignore')
        else:
            body = msg.get_payload(decode=True).decode(errors='ignore')
        
        features['body'] = ' '.join(body.split())
        features['links'] = re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', body)
        
        # Check for urgency keywords
        urgency_keywords = ['urgent', 'important', 'action required', 'verify', 'account suspended', 'password expired']
        features['urgency_keywords_found'] = any(keyword in body.lower() for keyword in urgency_keywords)

        return features
    except Exception as e:
        st.error(f"Error parsing email content: {e}")
        return None

# --- NEW: OpenAI Email Prediction Function (for Tab 2) ---
def get_email_openai_prediction(features):
    """
    Uses OpenAI to classify an email as phishing or legitimate.
    """
    if not features:
        return "Could not analyze due to feature extraction failure."

    prompt_features = (
        f"From: {features.get('from', 'N/A')}\n"
        f"Return-Path: {features.get('return_path', 'N/A')}\n"
        f"Domain Mismatch (From vs Return-Path): {features.get('domain_mismatch', 'N/A')}\n"
        f"SPF Status: {features.get('spf_status', 'N/A')}\n"
        f"DKIM Status: {features.get('dkim_status', 'N/A')}\n"
        f"DMARC Status: {features.get('dmarc_status', 'N/A')}\n"
        f"Subject: {features.get('subject', 'N/A')}\n"
        f"Urgency Keywords Found: {'Yes' if features.get('urgency_keywords_found') else 'No'}\n"
        f"Number of Links: {len(features.get('links', []))}\n"
        f"Email Body Snippet: {features.get('body', '')[:1000]}..."
    )
    try:
        client = openai.OpenAI(api_key=openai.api_key)
        response = client.chat.completions.create(
            model="gpt-3.5-turbo",
            messages=[
                {"role": "system", "content": "You are a cybersecurity expert. Classify an email as 'Phishing' or 'Legitimate' based on its features. Provide only the single-word classification."},
                {"role": "user", "content": f"Based on the following email data, is this a phishing email? \n\n{prompt_features}"}
            ],
            max_tokens=5,
            temperature=0.0,
        )
        return response.choices[0].message.content.strip()
    except openai.APIError as e:
        st.error(f"OpenAI API error: {e}")
        return "Analysis failed."
    except Exception as e:
        st.error(f"An unexpected error occurred: {e}")
        return "Analysis failed."


# --- Streamlit App UI ---
st.title("🛡️ Phishing Detector")

tab1, tab2 = st.tabs(["Website URL Analysis", "Email Content Analysis"])

# --- TAB 1: WEBSITE URL ANALYSIS ---
with tab1:
    st.header("Analyze a Website URL")
    st.write("Enter a URL to analyze its features and get a prediction on whether it's a potential phishing site.")
    
    with st.form(key='url_form'):
        url_input = st.text_input("Enter the full website URL", placeholder="e.g., https://www.google.com")
        submit_button_url = st.form_submit_button(label='Analyze URL')

    if submit_button_url and url_input:
        sanitized_url = url_input
        if not sanitized_url.startswith(('http://', 'https://')):
            sanitized_url = f"https://{sanitized_url}"

        with st.spinner(f"Analyzing {sanitized_url}... Please wait."):
            features = extract_features(sanitized_url)
            if features:
                st.subheader("📊 Extracted Features")
                col1, col2 = st.columns(2)
                with col1:
                    st.metric("URL Length", features.get('url_length', 'N/A'))
                    st.metric("Hostname Length", features.get('hostname_length', 'N/A'))
                    st.metric("Has HTTPS", "Yes" if features.get('has_https', 0) == 1 else "No")
                with col2:
                    st.metric("Number of Links", features.get('num_links', 'N/A'))
                    st.metric("Number of Forms", features.get('num_forms', 'N/A'))
                    st.metric("Contains '@' Symbol", "Yes" if features.get('has_at_symbol', 0) == 1 else "No")

                prediction = get_openai_prediction(features)
                
                st.subheader("🤖 AI Verdict")
                if "phishing" in prediction.lower():
                    st.error("This website is likely a **Phishing** site. Be careful!")
                elif "legitimate" in prediction.lower():
                    st.success("This website appears to be **Legitimate**.")
                    st.link_button("Open Webpage in New Tab", sanitized_url)
                else:
                    st.warning(f"Could not determine the status. AI response: {prediction}")
    elif submit_button_url:
        st.warning("Please enter a URL to analyze.")

# --- TAB 2: EMAIL CONTENT ANALYSIS ---
with tab2:
    st.header("Analyze Email Content")
    st.info("To get the email source: In Gmail, click the three dots next to the reply button and select 'Show original'. In Outlook, open the email, go to File > Properties, and find the 'Internet headers' section. Copy the entire content and paste it below.")

    with st.form(key='email_form'):
        email_input = st.text_area("Paste the full email source here", height=250, placeholder="Copy and paste the entire raw email content...")
        submit_button_email = st.form_submit_button(label='Analyze Email')

    if submit_button_email and email_input:
        with st.spinner("Analyzing email content... Please wait."):
            email_features = extract_email_features(email_input)

            if email_features:
                st.subheader("📊 Extracted Email Features")
                
                auth_col1, auth_col2, auth_col3 = st.columns(3)
                auth_col1.metric("SPF Check", email_features.get('spf_status', 'N/A').upper())
                auth_col2.metric("DKIM Check", email_features.get('dkim_status', 'N/A').upper())
                auth_col3.metric("DMARC Check", email_features.get('dmarc_status', 'N/A').upper())

                st.text(f"From: {email_features.get('from', 'N/A')}")
                st.text(f"Return-Path: {email_features.get('return_path', 'N/A')}")
                st.text(f"Subject: {email_features.get('subject', 'N/A')}")

                email_prediction = get_email_openai_prediction(email_features)

                st.subheader("🤖 AI Verdict")
                if "phishing" in email_prediction.lower():
                    st.error("This email is likely a **Phishing** attempt. Do not click any links!")
                elif "legitimate" in email_prediction.lower():
                    st.success("This email appears to be **Legitimate**.")
                else:
                    st.warning(f"Could not determine the status. AI response: {email_prediction}")

    elif submit_button_email:
        st.warning("Please paste email content to analyze.")


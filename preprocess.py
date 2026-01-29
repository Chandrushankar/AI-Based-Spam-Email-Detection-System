import os
import re
import string
import nltk
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize

# Set a local directory for NLTK data within the project
nltk_data_dir = os.path.join(os.path.dirname(__file__), 'nltk_data')
if not os.path.isdir(nltk_data_dir):
    os.makedirs(nltk_data_dir, exist_ok=True)
# Add the local directory to NLTK's search path
nltk.data.path.append(nltk_data_dir)

# Ensure required corpora are downloaded to the local directory
try:
    nltk.data.find('corpora/stopwords')
    nltk.data.find('tokenizers/punkt_tab')
except LookupError:
    nltk.download('stopwords', download_dir=nltk_data_dir)
    nltk.download('punkt_tab', download_dir=nltk_data_dir)

# Download necessary NLTK data
try:
    nltk.data.find('corpora/stopwords')
    nltk.data.find('tokenizers/punkt_tab')
except LookupError:
    nltk.download('stopwords')
    nltk.download('punkt_tab')

def clean_text(text):
    """Clean and normalize text.
    - Lowercase
    - Remove URLs
    - Remove punctuation
    - Tokenize
    - Remove stopwords
    """
    if not text:
        return ""
    # Lowercase
    text = text.lower()
    # Remove URLs
    text = re.sub(r'https?://\S+|www\.\S+', '', text)
    # Remove punctuation
    text = text.translate(str.maketrans('', '', string.punctuation))
    # Tokenize
    tokens = word_tokenize(text)
    # Remove stopwords
    stop_words = set(stopwords.words('english'))
    filtered_tokens = [word for word in tokens if word not in stop_words]
    return " ".join(filtered_tokens)

def extract_keywords(text, num=5):
    """
    Extracts potential suspicious keywords from text.
    In a real scenario, this could use TF-IDF scores or a list of known spam words.
    """
    cleaned = clean_text(text)
    words = cleaned.split()
    # Simple frequent word extraction for now
    freq = {}
    for w in words:
        freq[w] = freq.get(w, 0) + 1
    
    sorted_keywords = sorted(freq.items(), key=lambda x: x[1], reverse=True)
    return [word for word, count in sorted_keywords[:num]]

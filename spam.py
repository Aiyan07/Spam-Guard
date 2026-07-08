import pandas as pd
import re
import nltk
import joblib

from nltk.corpus import stopwords
from nltk.stem import PorterStemmer

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.metrics import accuracy_score, classification_report

nltk.download("stopwords")

df = pd.read_csv("spam.csv", encoding="latin-1")

df = df[["v1", "v2"]]
df.columns = ["label", "text"]

df["label"] = df["label"].map({
    "ham": 0,
    "spam": 1
})

ps = PorterStemmer()
stop_words = set(stopwords.words("english"))

def clean(text):

    text = text.lower()

    text = re.sub(r"[^a-z\\s]", "", text)

    words = text.split()

    words = [
        ps.stem(word)
        for word in words
        if word not in stop_words
    ]

    return " ".join(words)

df["clean_text"] = df["text"].apply(clean)

vectorizer = TfidfVectorizer(
    max_features=5000,
    ngram_range=(1, 2)
)

X = vectorizer.fit_transform(df["clean_text"])

y = df["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

model = MultinomialNB()

model.fit(X_train, y_train)

y_pred = model.predict(X_test)

accuracy = accuracy_score(y_test, y_pred)

print(f"Accuracy: {accuracy:.2%}")

print("\nClassification Report:\n")

print(
    classification_report(
        y_test,
        y_pred,
        target_names=["Ham", "Spam"]
    )
)

joblib.dump(model, "spam_model.pkl")
joblib.dump(vectorizer, "vectorizer.pkl")

print("\nModel saved successfully")

message = [
    "URGENT! Your bank account is blocked. Verify OTP 847291 immediately to avoid suspension. Click now."
]

cleaned_message = [clean(message[0])]

vector = vectorizer.transform(cleaned_message)

prediction = model.predict(vector)[0]

probability = model.predict_proba(vector)[0]

confidence = max(probability)

print("\nTest Message:\n")
print(message[0])

print("\nPrediction:")

if prediction == 1:
    print(f"Spam Message ({confidence:.2%} confidence)")
else:
    print(f"Not Spam ({confidence:.2%} confidence)")
import csv
import os
from collections import Counter


class DatasetStore:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.dataset_path = os.path.join(data_dir, "cleaned_indian_email_dataset.csv")
        self.pca_path = os.path.join(data_dir, "email_pca_output.csv")
        self.records = []
        self.pca_records = []
        self.by_email = {}
        self.load()

    def load(self):
        with open(self.dataset_path, "r", encoding="utf-8-sig", newline="") as source:
            self.records = list(csv.DictReader(source))

        if os.path.exists(self.pca_path):
            with open(self.pca_path, "r", encoding="utf-8-sig", newline="") as source:
                self.pca_records = list(csv.DictReader(source))

        for record in self.records:
            self.by_email.setdefault(record.get("Email Address", "").strip().lower(), record)

    def find_email(self, email):
        record = self.by_email.get(email.strip().lower())
        if not record:
            return None
        return {
            key: value
            for key, value in record.items()
            if key in (
                "Email Address", "Category", "Subcategory", "Domain",
                "Disposable", "Spam", "Country", "Language",
                "domain_length", "digit_count", "dot_count", "subdomain_count"
            )
        }

    def summary(self):
        categories = Counter(r.get("Category", "Unknown") for r in self.records)
        subcategories = Counter(r.get("Subcategory", "Unknown") for r in self.records)
        countries = Counter(r.get("Country", "Unknown") for r in self.records)
        return {
            "dataset_rows": len(self.records),
            "pca_rows": len(self.pca_records),
            "categories": dict(categories.most_common()),
            "subcategories": dict(subcategories.most_common(20)),
            "countries": dict(countries.most_common()),
            "disposable": sum(r.get("Disposable", "").lower() == "true" for r in self.records),
            "spam": sum(r.get("Spam", "").lower() == "true" for r in self.records)
        }

    def sample(self, limit=10):
        limit = max(1, min(limit, 100))
        return self.records[:limit]

    def pca_sample(self, limit=10):
        limit = max(1, min(limit, 100))
        return self.pca_records[:limit]

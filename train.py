"""Train the DDoS model on raw feature values (the same form app.py receives)."""
import pickle

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

FEATURES = ['switch', 'pktcount', 'bytecount', 'dur', 'dur_nsec', 'flows', 'pktrate',
            'Pairflow', 'port_no', 'tx_bytes', 'rx_bytes', 'tx_kbps', 'rx_kbps']

data = pd.read_csv('dataset_sdn.csv').dropna()
data = data.drop_duplicates(subset=FEATURES + ['label'])

X_train, X_test, y_train, y_test = train_test_split(
    data[FEATURES].to_numpy(dtype=float), data['label'],
    test_size=0.3, random_state=42, stratify=data['label'])

model = RandomForestClassifier(n_estimators=10, random_state=42)
model.fit(X_train, y_train)

pred = model.predict(X_test)
print(f'Rows used: {len(data)}')
print(f'Test accuracy: {accuracy_score(y_test, pred):.4f}')
print(classification_report(y_test, pred))

with open('ddos.sav', 'wb') as f:
    pickle.dump(model, f)

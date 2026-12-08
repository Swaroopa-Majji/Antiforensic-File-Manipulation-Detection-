# Anti-Forensic File Manipulation Detection

A Python and Streamlit project that uses rule-based checks to flag possible file tampering. The app shows a risk score, file hashes, and a downloadable PDF report.

## Run locally

From the project folder in VS Code, open a terminal and run:

```powershell
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Open the local URL shown in the terminal and try a harmless test file you created yourself.

## Interpreting results

A flagged result is a lead for further investigation, not proof of tampering. Use only files you have permission to examine. Do not commit real evidence, workplace logs, or credentials to this public repository.

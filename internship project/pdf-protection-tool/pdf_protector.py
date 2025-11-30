import sys
from PyPDF2 import PdfReader, PdfWriter


def create_password_protected_pdf(input_pdf_path: str, output_pdf_path: str, password: str) -> None:
   
    reader = PdfReader(input_pdf_path)

    writer = PdfWriter()

    for page in reader.pages:
        writer.add_page(page)

    writer.encrypt(password)

    with open(output_pdf_path, "wb") as output_file:
        writer.write(output_file)

def main() -> None:
 
    if len(sys.argv) != 4:
        print("Usage: python pdf_protector.py <input.pdf> <output.pdf> <password>")
        sys.exit(1)

    input_pdf = sys.argv[1]
    output_pdf = sys.argv[2]
    password = sys.argv[3]

    try:
        create_password_protected_pdf(input_pdf, output_pdf, password)
        print(f"✅ Done! Protected PDF saved as: {output_pdf}")
    except FileNotFoundError:
        print(f" Error: Could not find input file: {input_pdf}")
    except Exception as e:
        print(f"Something went wrong: {e}")

if __name__ == "__main__":
    main()

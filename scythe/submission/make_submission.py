import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
SOURCE = HERE.parent / "scythe_v0_2_en.tex"
INTRODUCTION = HERE / "introduction.tex"
EDITION = HERE / "scythe_submission.tex"

DATE = "\\date{Version "
CONTENTS = "\\tableofcontents"
NOTES = "\\section*{Release notes}\n\\addcontentsline{toc}{section}{Release notes}\n"
SCOPE = "\\section{Scope and level of claim}\\label{sec:scope}\n"
REFERENCES = "\\begin{thebibliography}"
END = "\\end{document}"
COUNTED = ("theorem", "lemma", "proposition", "corollary", "definition", "assumption", "remark",
           "table", "thebibliography")
DASHES = (chr(0x2013), chr(0x2014), "--")


def parts(source):
    for mark in (DATE, CONTENTS, NOTES, SCOPE, REFERENCES, END):
        if source.count(mark) != 1:
            raise ValueError(f"the source has {source.count(mark)} copies of {mark!r}, expected one")
    marks = [source.index(mark) for mark in (DATE, CONTENTS, NOTES, SCOPE, REFERENCES, END)]
    if marks != sorted(marks):
        raise ValueError("the parts of the source are not in the expected order")
    date, contents, notes, scope, references, end = marks
    return {
        "head": source[:date],
        "front": source[date:contents],
        "notes": source[notes + len(NOTES):scope],
        "body": source[scope + len(SCOPE):references],
        "references": source[references:end],
    }


def checked_introduction(introduction, source):
    for dash in DASHES:
        if dash in introduction:
            raise ValueError(f"the introduction contains {dash!r}")
    labels = set(re.findall(r"\\label\{([^}]+)\}", source)) | {"sec:notes"}
    entries = set(re.findall(r"\\bibitem\{([^}]+)\}", source))
    used = {key for group in re.findall(r"\\ref\{([^}]+)\}", introduction) for key in group.split(",")}
    cited = {key for group in re.findall(r"\\cite\{([^}]+)\}", introduction) for key in group.split(",")}
    if used - labels or cited - entries:
        raise ValueError(f"the introduction names unknown labels {sorted(used - labels)} "
                         f"or entries {sorted(cited - entries)}")
    return introduction


def edition(source, introduction):
    part = parts(source)
    text = (part["head"]
            + part["front"].replace(DATE, "\\date{Submission edition of version ")
            + "\\section{Introduction}\\label{sec:scope}\n\n"
            + checked_introduction(introduction, source)
            + part["body"]
            + part["references"]
            + "\\appendix\n\n\\section{Release notes}\\label{sec:notes}\n"
            + part["notes"]
            + END + "\n")
    for name in COUNTED:
        opening = "\\begin{" + name + "}"
        if text.count(opening) != source.count(opening):
            raise ValueError(f"the edition has {text.count(opening)} {name} environments, "
                             f"the source has {source.count(opening)}")
    if CONTENTS in text or "\\date{Submission edition of version " not in text:
        raise ValueError("the front matter of the edition is not as expected")
    return text


def main():
    text = edition(SOURCE.read_text(), INTRODUCTION.read_text())
    if "--check" in sys.argv[1:]:
        if not EDITION.exists() or EDITION.read_text() != text:
            print(f"{EDITION.name} is out of date: run python3 scythe/submission/make_submission.py")
            sys.exit(1)
        print("SUBMISSION EDITION UP TO DATE")
        return
    EDITION.write_text(text)
    print(f"wrote {EDITION.relative_to(HERE.parent.parent)}")


if __name__ == "__main__":
    main()

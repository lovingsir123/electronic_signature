"""HTTP routes: auth views, dashboard, per-user upload/download/delete."""

import io

from flask import (Blueprint, abort, current_app, flash, redirect,
                   render_template, request, send_file, url_for)
from flask_login import current_user, login_required, login_user, logout_user
from flask_wtf import FlaskForm
from flask_wtf.file import FileField
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired

from db import get_db

from . import pdfsign, sharing, storage
from .auth import register_user, verify_or_lock
from .models import list_files_for_owner, list_shares_for_owner, list_shares_for_requester, list_pending_for_owner, list_requests_for_requester

bp = Blueprint("vault", __name__)

# Fixed client-facing strings (generic by design: see auth.verify_or_lock for
# the lockout ruling, and the storage docstring for metadata indistinguishability).
GENERIC_LOGIN_MSG = "Invalid username or password."
GENERIC_REGISTER_MSG = "Registration failed. Check the details and try again."
CREATED_MSG = "Account created. Please log in."
NO_FILE_MSG = "No file selected."
BAD_EXT_MSG = "Invalid file type."
DELETED_MSG = "File deleted."
NOT_FOUND_MSG = "File not found."

# Canonical general-purpose mime per allowlisted extension. The mime stored in
# META comes from the uploading client, so download rebuilds it from the
# extension instead of echoing stored data -- an attacker can never make a
# blob surface as text/html or any scripted type.
SAFE_MIMES = {
    "pdf": "application/pdf",
    "doc": "application/msword",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xls": "application/vnd.ms-excel",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "ppt": "application/vnd.ms-powerpoint",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "txt": "text/plain",
    "csv": "text/csv",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "png": "image/png",
    "mp4": "video/mp4",
    "mov": "video/quicktime",
    "avi": "video/x-msvideo",
    "mkv": "video/x-matroska",
}


class RegisterForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Create account")


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Log in")


class UploadForm(FlaskForm):
    # No FileRequired here: an empty submit gets the dedicated NO_FILE flash.
    file = FileField("File")
    submit = SubmitField("Upload")


class DeleteForm(FlaskForm):
    # CSRF token only; FlaskForm injects it via hidden_tag().
    submit = SubmitField("Delete")


class RequestForm(FlaskForm):
    owner_username = StringField("Owner username", validators=[DataRequired()])
    note = StringField("What do you need? (optional)")
    submit = SubmitField("Request access")


class ApproveForm(FlaskForm):
    file_id = StringField("File", validators=[DataRequired()])
    submit = SubmitField("Approve & share")


class CsrfForm(FlaskForm):
    # CSRF token only; FlaskForm injects it via hidden_tag().
    submit = SubmitField("Submit")


@bp.app_template_filter("hsize")
def _hsize(num):
    """Human-readable byte size for the dashboard table."""
    size = float(num or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if size == int(size) else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TiB"


@bp.get("/health")
def health():
    from flask import jsonify

    return jsonify({"status": "ok"}), 200


@bp.get("/")
def index():
    return redirect(
        url_for("vault.dashboard" if current_user.is_authenticated else "vault.login")
    )


@bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("vault.dashboard"))
    form = RegisterForm()
    if form.validate_on_submit():
        # Same generic message for weak inputs and a taken username.
        user = register_user(form.username.data, form.password.data)
        if user is not None:
            flash(CREATED_MSG)
            return redirect(url_for("vault.login"))
        flash(GENERIC_REGISTER_MSG)
    return render_template("register.html", form=form)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("vault.dashboard"))
    form = LoginForm()
    if form.validate_on_submit():
        user = verify_or_lock(form.username.data, form.password.data)
        if user is None:
            # One message for wrong password, unknown user and locked account,
            # so the rate-limit state is never reflected to an unauthenticated
            # caller.
            flash(GENERIC_LOGIN_MSG)
        else:
            login_user(user)
            flash("Logged in.")
            return redirect(url_for("vault.dashboard"))
    return render_template("login.html", form=form)


@bp.get("/logout")
@login_required
def logout():
    logout_user()
    flash("Logged out.")
    return redirect(url_for("vault.login"))


@bp.get("/dashboard")
@login_required
def dashboard():
    # Deliberate metadata floor: the dashboard reads only DB columns (id, size,
    # date). Plaintext filename/mime live only inside the encrypted blobs, and
    # listing them would mean decrypting every file on every visit; the
    # original name is surfaced only in the upload flash and inside META.
    files = list_files_for_owner(get_db(), int(current_user.get_id()))
    return render_template(
        "dashboard.html", form=UploadForm(), files=files
    )


@bp.post("/upload")
@login_required
def upload():
    form = UploadForm()
    if not form.validate_on_submit():
        # CSRF failures already returned a 400 before we got here.
        return redirect(url_for("vault.dashboard"))

    f = form.file.data
    if f is None or not f.filename:
        flash(NO_FILE_MSG)
        return redirect(url_for("vault.dashboard"))

    filename = f.filename
    if not storage.check_extension(filename):
        # Generic: the rejected name is never echoed back.
        flash(BAD_EXT_MSG)
        return redirect(url_for("vault.dashboard"))

    row = storage.save_upload(
        current_app.config["UPLOAD_FOLDER"],
        f.read(),
        user_id=int(current_user.get_id()),
        filename=filename,
        mime=f.mimetype or "application/octet-stream",
        master=current_app.config["MASTER_KEY_BYTES"],
    )
    # The plaintext original name exists only here (flash) and inside META.
    flash(f"Upload complete: {filename} (File ID: {row['id']}).")
    return redirect(url_for("vault.dashboard"))


@bp.get("/download/<file_id>")
@login_required
def download(file_id):
    result = storage.load_user_file(
        int(current_user.get_id()), file_id,
        master=current_app.config["MASTER_KEY_BYTES"],
    )
    if result is None:
        # One generic 404 for not-found, not-owner, tamper and crypto failure.
        abort(404)
    plaintext, meta = result
    ext = (meta.get("filename") or "").rpartition(".")[-1].lower()
    return send_file(
        io.BytesIO(plaintext),
        mimetype=SAFE_MIMES.get(ext, "application/octet-stream"),
        download_name=meta["filename"],
        as_attachment=True,
    )


@bp.post("/delete/<file_id>")
@login_required
def delete(file_id):
    form = DeleteForm()
    if form.validate_on_submit():
        ok = storage.delete_user_file(int(current_user.get_id()), file_id)
        flash(DELETED_MSG if ok else NOT_FOUND_MSG)
    else:
        flash("Request rejected.")
    return redirect(url_for("vault.dashboard"))


# --- assignment-2 sharing -----------------------------------------------------

SHARE_REQUEST_MSG = "Access request sent."
SHARE_REQUEST_FAILED_MSG = "Could not send request. Check the username."
SHARE_APPROVED_MSG = (
    "Shared. Send the key artifact to the requester through an alternate "
    "channel outside this app (e.g. email or WhatsApp)."
)
SHARE_DENIED_MSG = "Request denied."
SHARE_REVOKED_MSG = "Share revoked."
SHARE_FAILED_MSG = "Sharing failed."
KEY_NOT_FOUND_MSG = "Key not found."
SHARED_NOT_FOUND_MSG = "Not found."


def _uid() -> int:
    return int(current_user.get_id())


def _usernames(db, ids) -> dict:
    ids = [i for i in {int(i) for i in ids if i is not None}]
    if not ids:
        return {}
    marks = ",".join("?" * len(ids))
    rows = db.execute(f"SELECT id, username FROM users WHERE id IN ({marks})", ids).fetchall()
    return {r["id"]: r["username"] for r in rows}


@bp.post("/share/request")
@login_required
def share_request():
    form = RequestForm()
    if form.validate_on_submit():
        db = get_db()
        rid = sharing.create_request(
            db, owner_name=form.owner_username.data, requester_id=_uid(),
            note=(form.note.data or "").strip(),
        )
        if rid is not None:
            db.commit()
            flash(SHARE_REQUEST_MSG)
        else:
            flash(SHARE_REQUEST_FAILED_MSG)
    else:
        flash(SHARE_REQUEST_FAILED_MSG)
    return redirect(url_for("vault.shared"))


@bp.get("/shared")
@login_required
def shared():
    db = get_db()
    uid = _uid()
    pending = list_pending_for_owner(db, uid)
    sent = list_requests_for_requester(db, uid)
    owned = list_shares_for_owner(db, uid)
    received = list_shares_for_requester(db, uid)
    names = _usernames(
        db,
        [r["owner_id"] for r in pending] + [r["requester_id"] for r in pending]
        + [r["owner_id"] for r in sent] + [r["requester_id"] for r in owned]
        + [r["owner_id"] for r in received],
    )
    return render_template(
        "shared.html",
        request_form=RequestForm(),
        approve_form=ApproveForm(),
        csrf_form=CsrfForm(),
        files=list_files_for_owner(db, uid),
        pending=pending, sent=sent, owned=owned, received=received,
        names=names,
    )


@bp.post("/share/approve/<int:request_id>")
@login_required
def share_approve(request_id):
    form = ApproveForm()
    if not form.validate_on_submit():
        abort(404)
    db = get_db()
    share = sharing.approve(
        db, request_id, owner_id=_uid(), file_id=form.file_id.data.strip(),
        master=current_app.config["MASTER_KEY_BYTES"],
        shared_dir=current_app.config["SHARED_FOLDER"],
    )
    if share is None:
        abort(404)
    db.commit()
    flash(SHARE_APPROVED_MSG)
    return redirect(url_for("vault.share_artifact", share_id=share["id"]))


@bp.post("/share/deny/<int:request_id>")
@login_required
def share_deny(request_id):
    form = CsrfForm()
    if not form.validate_on_submit():
        abort(404)
    db = get_db()
    if not sharing.deny(db, request_id, owner_id=_uid()):
        abort(404)
    db.commit()
    flash(SHARE_DENIED_MSG)
    return redirect(url_for("vault.shared"))


@bp.post("/share/revoke/<share_id>")
@login_required
def share_revoke(share_id):
    form = CsrfForm()
    if not form.validate_on_submit():
        abort(404)
    db = get_db()
    if not sharing.revoke(
        db, share_id, owner_id=_uid(), shared_dir=current_app.config["SHARED_FOLDER"]
    ):
        abort(404)
    db.commit()
    flash(SHARE_REVOKED_MSG)
    return redirect(url_for("vault.shared"))


def _artifact_share(share_id):
    """Share row visible to owner or requester, not revoked, or None."""
    share = sharing.get_share(get_db(), share_id)
    if (
        share is None
        or share["revoked"]
        or _uid() not in (share["owner_id"], share["requester_id"])
    ):
        return None
    return share


@bp.get("/share/artifact/<share_id>")
@login_required
def share_artifact(share_id):
    share = _artifact_share(share_id)
    if share is None:
        abort(404)
    artifact = sharing.artifact_for(share)
    return render_template("share_artifact.html", share=share, artifact_b64=_b64(artifact))


@bp.get("/share/artifact/<share_id>.txt")
@login_required
def share_artifact_txt(share_id):
    share = _artifact_share(share_id)
    if share is None:
        abort(404)
    return _b64(sharing.artifact_for(share)) + "\n", 200, {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Disposition": f'attachment; filename="share-{share_id}.key.txt"',
        "Cache-Control": "no-store",
    }


def _b64(data: bytes) -> str:
    import base64

    return base64.b64encode(data).decode("ascii")


@bp.get("/shared/download/<share_id>")
@login_required
def shared_download(share_id):
    result = sharing.open_shared(
        get_db(), share_id, requester_id=_uid(),
        master=current_app.config["MASTER_KEY_BYTES"],
        shared_dir=current_app.config["SHARED_FOLDER"],
    )
    if result is None:
        abort(404)  # generic 404: not-found / not-requester / revoked / tamper
    plaintext, meta = result
    ext = (meta.get("filename") or "").rpartition(".")[-1].lower()
    response = send_file(
        io.BytesIO(plaintext),
        mimetype=SAFE_MIMES.get(ext, "application/octet-stream"),
        download_name=meta["filename"],
        as_attachment=True,
    )
    response.headers["Cache-Control"] = "no-store"  # shared plaintext must not cache
    return response


@bp.get("/account/key.pem")
@login_required
def own_private_key():
    db = get_db()
    uid = _uid()
    master = current_app.config["MASTER_KEY_BYTES"]
    sharing.ensure_user_keys(db, uid, master)
    db.commit()
    priv = sharing.requester_private_key(db, uid, master)
    if priv is None:
        abort(404)
    return priv.decode("ascii"), 200, {
        "Content-Type": "application/x-pem-file",
        "Content-Disposition": f'attachment; filename="user-{uid}-private-key.pem"',
        "Cache-Control": "no-store",
    }


# ---------------------------------------------------------------------------
# Assignment 3: PDF digital signatures (own keypair; embedded; verify)
# ---------------------------------------------------------------------------
PDF_EXT = "pdf"
SIGNED_PDF_MIME = "application/pdf"


def _is_pdf(meta, plaintext: bytes) -> bool:
    name = (meta.get("filename") or "").lower()
    return name.endswith(".pdf") and plaintext.startswith(b"%PDF-")


@bp.post("/sign/<file_id>")
@login_required
def sign_pdf(file_id):
    form = CsrfForm()
    if not form.validate_on_submit():
        abort(400)
    uid = _uid()
    db = get_db()
    master = current_app.config["MASTER_KEY_BYTES"]
    loaded = storage.load_user_file(uid, file_id, master=master)
    if loaded is None:
        abort(404)  # not found OR not owner OR crypto failure
    plaintext, meta = loaded
    if not _is_pdf(meta, plaintext):
        abort(404)  # only PDFs can be signed; generic
    # generate a keypair for users who do not yet have one
    sharing.ensure_user_keys(db, uid, master)
    db.commit()
    priv = sharing.requester_private_key(db, uid, master)
    if priv is None:
        abort(404)
    name = current_user.username
    try:
        signed = pdfsign.sign_pdf(plaintext, priv, name=name)
    except pdfsign.PdfSignError:
        abort(400)
    base = (meta.get("filename") or "document.pdf").rsplit("/", 1)[-1].rsplit(".", 1)[0]
    return send_file(
        io.BytesIO(signed),
        mimetype=SIGNED_PDF_MIME,
        download_name=f"{base}.signed.pdf",
        as_attachment=True,
    )


@bp.get("/verify")
@login_required
def verify_form():
    return render_template("verify.html", result=None)


@bp.post("/verify")
@login_required
def verify_pdf():
    form = CsrfForm()
    if not form.validate_on_submit():
        abort(400)
    f = request.files.get("file")
    if f is None or not f.filename:
        return render_template("verify.html", result=None, error="No file selected.")
    data = f.read()
    if len(data) > current_app.config.get("MAX_CONTENT_LENGTH", 64 * 1024 * 1024):
        return render_template("verify.html", result=None, error="File too large.")
    result = pdfsign.verify_pdf(data)
    return render_template("verify.html", result=result)

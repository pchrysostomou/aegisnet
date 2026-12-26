/** The rule is the API's (`check_password_policy`): length, and nothing about which characters. */
export const PASSWORD_MIN = 12;
export const PASSWORD_MAX = 128;

export function NewPassword() {
  const rule = {
    type: "password",
    autoComplete: "new-password",
    minLength: PASSWORD_MIN,
    maxLength: PASSWORD_MAX,
    required: true,
  };
  return (
    <>
      <div className="field">
        <label htmlFor="new_password">New password</label>
        <input id="new_password" name="new_password" aria-describedby="password-rule" {...rule} />
        <span className="control-note" id="password-rule">
          At least {PASSWORD_MIN} characters. A few words you will remember do better than symbols.
        </span>
      </div>
      <div className="field">
        <label htmlFor="repeated">Repeat the new password</label>
        <input id="repeated" name="repeated" {...rule} />
      </div>
    </>
  );
}

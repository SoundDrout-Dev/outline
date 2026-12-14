// @vitest-isolate true
import { http, HttpResponse } from "msw";
import { server } from "@server/test/msw";

interface SignInUser {
  email: string | null;
  update: (values: { email: string }) => Promise<unknown>;
}

interface SignInResult {
  authentication?: { providerId: string };
}

type Done = (
  err: Error | null,
  user: SignInUser | null,
  result?: SignInResult
) => void;

type Verify = (
  req: unknown,
  accessToken: string,
  refreshToken: string,
  params: { expires_in: number },
  profile: unknown,
  done: Done
) => Promise<void>;

interface CapturedStrategy {
  scope?: string[];
  verify?: Verify;
}

const { captured } = vi.hoisted(() => ({
  captured: {} as CapturedStrategy,
}));

vi.mock("passport-oauth2", () => ({
  Strategy: class MockStrategy {
    name = "discord";

    constructor(options: { scope: string[] }, verify: Verify) {
      captured.scope = options.scope;
      captured.verify = verify;
    }

    authenticate() {
      // not used, the verify callback is invoked directly
    }
  },
}));

vi.mock("../env", () => ({
  default: {
    URL: "https://app.outline.dev",
    DISCORD_CLIENT_ID: "client-id",
    DISCORD_CLIENT_SECRET: "client-secret",
    DISCORD_SERVER_ID: undefined,
    DISCORD_SERVER_ROLES: undefined,
  },
}));

const discordId = () =>
  `${Date.now()}${Math.floor(Math.random() * 100000)}`.padEnd(18, "0");

/**
 * Runs the Discord verify callback for a profile returned by the mocked API.
 *
 * @param id the Discord user ID of the profile.
 * @returns the signed in user and provisioning result.
 */
async function signIn(id: string) {
  server.use(
    http.get("https://discord.com/api/users/@me", () =>
      HttpResponse.json({
        id,
        username: "tester",
        global_name: null,
        discriminator: "0",
        avatar: null,
        locale: "en-US",
      })
    )
  );

  const verify = captured.verify;
  if (!verify) {
    throw new Error("Discord strategy was not registered");
  }

  const ctx = { ip: "127.0.0.1", state: {}, query: {}, hostname: "localhost" };

  return new Promise<{ user: SignInUser; result?: SignInResult }>(
    (resolve, reject) => {
      void verify(
        { ctx },
        "access-token",
        "refresh-token",
        { expires_in: 3600 },
        undefined,
        (err, user, result) => {
          if (err || !user) {
            reject(err ?? new Error("No user returned"));
            return;
          }
          resolve({ user, result });
        }
      );
    }
  );
}

describe("discord auth", () => {
  beforeAll(async () => {
    vi.resetModules();
    await import("./discord");
  });

  it("does not request the email scope", () => {
    expect(captured.scope).toEqual(["identify"]);
  });

  it("provisions a user with a synthetic address when the profile has no email", async () => {
    const id = discordId();
    const { user, result } = await signIn(id);

    expect(user.email).toEqual(`${id}@discord.invalid`);
    expect(result?.authentication?.providerId).toEqual(id);
  });

  it("replaces a previously stored email on the next sign in", async () => {
    const id = discordId();
    const first = await signIn(id);
    await first.user.update({ email: "real@example.com" });

    const second = await signIn(id);

    expect(second.user.email).toEqual(`${id}@discord.invalid`);
  });
});

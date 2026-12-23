import { Input } from "@/components/ui/input";
import { Field } from "./fields";

/** 拼成 `Change::UpsertRoute.basic_auth` 所需的 `user:password`，由控制面在 apply 时原子写入。 */
export const formatBasicAuth = (user: string, password: string) => `${user.trim()}:${password}`;

/** 用户名、密码两个输入框。 */
export function AuthFields({ user, password, onUser, onPassword }: { user: string; password: string; onUser: (v: string) => void; onPassword: (v: string) => void }) {
  return (
    <div className="grid grid-cols-2 gap-3">
      <Field label="用户名" htmlFor="ba-user">
        <Input id="ba-user" value={user} onChange={(e) => onUser(e.target.value)} autoComplete="username" />
      </Field>
      <Field label="密码" htmlFor="ba-pass" help="至少 8 位">
        <Input id="ba-pass" type="password" value={password} onChange={(e) => onPassword(e.target.value)} autoComplete="new-password" />
      </Field>
    </div>
  );
}

export const authReady = (user: string, password: string) => !!user.trim() && password.length >= 8;

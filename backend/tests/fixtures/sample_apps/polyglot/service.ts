import { ApiClient } from "./client";

export interface UserProfile {
  id: number;
  role: string;
}

export class UserService extends BaseService {
  public async getProfile(userId: number): Promise<UserProfile> {
    const res = await fetch(`/api/users/${userId}/profile`);
    return res.json();
  }
}

export function runDynamic(handlers: Record<string, Function>, key: string) {
  return handlers[key]();
}

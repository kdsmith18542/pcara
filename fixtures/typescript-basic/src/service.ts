import { Team, User } from './models';

export function loadTeam(name: string): Team {
  const team = new Team(name);
  const user: User = { id: '1', name };
  team.add(user);
  return team;
}

export const defaultName = 'demo';

export default function boot(): void {
  loadTeam(defaultName);
}

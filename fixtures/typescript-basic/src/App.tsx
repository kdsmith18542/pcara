import { loadTeam } from './service';

export function App(): JSX.Element {
  const team = loadTeam('ui');
  return <div>{team.size}</div>;
}

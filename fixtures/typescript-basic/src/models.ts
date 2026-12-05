export interface User {
  id: string;
  name: string;
}

export type UserId = string;

export class Team {
  private members: User[] = [];

  constructor(public name: string) {}

  add(user: User): void {
    this.members.push(user);
  }

  get size(): number {
    return this.members.length;
  }
}

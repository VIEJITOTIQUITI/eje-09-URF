import { ConflictException, Injectable, NotFoundException, UnauthorizedException } from '@nestjs/common';
import { UpdateAuthDto } from './dto/update-auth.dto';
import { CreateUserDto } from './dto/create-user.dto';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { User } from './entities/user.entity';
import { LoginUserDto } from './dto/login-user.dto';
import * as bcrypt from 'bcrypt';
import { JwtService } from '@nestjs/jwt';

@Injectable()
export class AuthService {

  constructor (@InjectRepository(User) private userRepository: Repository<User>,private jwtService:JwtService){
  }

  async create(createUserDto: CreateUserDto) {
    const {email, password} = createUserDto;
    const emailExist= await this.userRepository.findOneBy({email});
    if(emailExist){
      const error={
        "saturacion" : 400,
        "error": "conflict",
        "message": ["El email ya existe"]
      }
      throw new ConflictException (error)
    }
    const hashPassword = await bcrypt.hash(password,10);
    createUserDto.password=hashPassword;
    const user = await this.userRepository.save(createUserDto);
    delete user.password;
    return user;
  }
  
  async login(loginUserDto:LoginUserDto){
    const {email,password}= loginUserDto;
    //1Vderificar que si email exista
    const emailExist=await this.userRepository.findOneBy({email})
    if(!emailExist){
      const error={
        "saturacion" : 404,
        "error": "Not Found",
        "message": ["El usuario no existe"]
      }
      throw new NotFoundException (error)
    }
    //2.Comparar las contraseñas que sean iguales
    const getPassword = await bcrypt.compare(password,emailExist.password)
    if (!getPassword) {
      const error={
        "saturacion" : 401,
        "error": "User Not Authorized",
        "message": ["Credenciales incorrectas"]
      }
      throw new UnauthorizedException(error)
    }
    //3.Regresar el token JWT
    // el token es la credencial
    // Datos significativos
    const payload ={
      sub:emailExist.id, 
      name: emailExist.name, 
      email:emailExist.email}
    const token = await this.jwtService.signAsync(payload)
    return { access_token: token }
  }

  findAll() {
    return `This action returns all auth`;
  }

  findOne(id: number) {
    return `This action returns a #${id} auth`;
  }

  update(id: number, updateAuthDto: UpdateAuthDto) {
    return `This action updates a #${id} auth`;
  }

  remove(id: number) {
    return `This action removes a #${id} auth`;
  }
}